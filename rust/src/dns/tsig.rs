//! RFC 2136. Delete the individual proof (class NONE), never the RRset.
//! Only the operator's configured server is used. Require a signed response.
use super::{
    native::{Context, check},
    *,
};
use ::domain::{
    base::{
        Message, MessageBuilder, Name, Record, Ttl,
        iana::{Class, Opcode, Rcode, Rtype},
    },
    rdata::{Txt, tsig::Time48},
    tsig::{Algorithm, ClientTransaction, Key, KeyName},
};
use std::{
    io::{Read, Write},
    net::{IpAddr, TcpStream},
    time::Duration,
};

pub(super) fn change(ctx: &Context<'_>, deleting: bool) -> Result<()> {
    let key_name = ctx.c("key_name");
    let bare = key_name.strip_suffix('.').unwrap_or(key_name);
    check(domain(bare) || (!bare.contains('.') && code(bare)))?;
    let key = Key::new(
        Algorithm::Sha256,
        &STANDARD.decode(ctx.c("secret"))?,
        key_name.parse::<KeyName>()?,
        None,
        None,
    )?;
    let server = ctx.host.parse::<IpAddr>()?;
    let mut msg = MessageBuilder::new_vec();
    let mut random = [0; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
        .map_err(|_| "random source unavailable")?;
    let id = u16::from_be_bytes(random);
    msg.header_mut().set_id(id);
    msg.header_mut().set_opcode(Opcode::UPDATE);
    let mut question = msg.question();
    question.push((ctx.zone.parse::<Name<Vec<u8>>>()?, Rtype::SOA, Class::IN))?;
    let mut update = question.authority();
    let (class, ttl) = if deleting {
        (Class::NONE, 0)
    } else {
        (Class::IN, 300)
    };
    let data = Txt::from_octets([&[ctx.value.len() as u8][..], ctx.value.as_bytes()].concat())
        .map_err(|_| "invalid TXT record")?;
    update.push(Record::new(
        ctx.name.parse::<Name<Vec<u8>>>()?,
        class,
        Ttl::from_secs(ttl),
        data,
    ))?;
    let mut request = update.additional();
    let signer = ClientTransaction::request(&key, &mut request, Time48::now())?;
    let mut tcp = TcpStream::connect_timeout(&(server, 53).into(), Duration::from_secs(10))?;
    tcp.set_read_timeout(Some(Duration::from_secs(15)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    let bytes = request.as_slice();
    tcp.write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
    tcp.write_all(bytes)?;
    let mut len = [0; 2];
    tcp.read_exact(&mut len)?;
    let mut reply = vec![0; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut reply)?;
    let mut response = Message::from_octets(reply)?;
    signer.answer(&mut response, Time48::now())?;
    let header = response.header();
    check(
        header.id() == id
            && header.qr()
            && header.opcode() == Opcode::UPDATE
            && !header.tc()
            && header.rcode() == Rcode::NOERROR,
    )
}
