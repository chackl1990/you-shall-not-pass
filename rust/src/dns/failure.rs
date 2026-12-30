//! A DNS error that can safely cross the worker boundary. No request URL,
//! headers, body, substituted arguments or provider text enter the report.
use super::http;
use std::fmt;

#[derive(Debug)]
pub(crate) struct StepFailure {
    phase: &'static str,
    step: Option<(usize, &'static str)>,
    status: Option<u16>,
    hint: &'static str,
}

fn rejection(status: u16) -> &'static str {
    match status {
        300..=399 => "redirect refused. Use the final HTTPS endpoint",
        400 | 422 => "check request fields, TXT format and zone name",
        401 => "check authentication method and credentials",
        403 => "check token permissions and access to this zone",
        404 => "check the API path, zone and record ID",
        405 => "check the HTTP method for this endpoint",
        409 => "check for an existing TXT record or a concurrent change",
        415 => "check whether the endpoint expects form or JSON data",
        429 => "provider rate limit reached. Wait before retrying",
        500..=599 => "provider service error",
        _ => "request rejected by the DNS provider",
    }
}

impl StepFailure {
    pub(super) fn from_error(
        phase: &'static str,
        step: Option<(usize, &str)>,
        response: Option<u16>,
        error: &(dyn std::error::Error + 'static),
    ) -> Self {
        let step = step.map(|(index, method)| {
            (
                index,
                match method {
                    "GET" => "GET",
                    "POST" => "POST",
                    "PUT" => "PUT",
                    "DELETE" => "DELETE",
                    "PATCH" => "PATCH",
                    _ => "unsupported method",
                },
            )
        });
        let (status, hint) = match error.downcast_ref::<http::Failure>() {
            Some(http::Failure::Connection(reason)) => (None, *reason),
            Some(http::Failure::Status(status)) => (Some(*status), rejection(*status)),
            None if response.is_some_and(|s| !(200..300).contains(&s)) => {
                (response, rejection(response.unwrap()))
            }
            None => (
                response,
                match error.to_string().as_str() {
                    "no matching Cloudflare zone" => {
                        "no active zone found. Check Zone Read permission or set the Zone ID"
                    }
                    "invalid provider response" => {
                        "expected JSON. Check the endpoint and response format"
                    }
                    "missing DNS response header" => "required response header missing",
                    "unexpected DNS text" => "text check failed. Check equals, contains or prefix",
                    "missing expected field" => "expect failed. The JSON pointer is missing",
                    "unexpected DNS response" => {
                        "expect failed. Check the expected value and JSON type"
                    }
                    "unexpected present field" => "absent failed. An excluded field was present",
                    "missing required field" => {
                        "present failed. A required field is missing or null"
                    }
                    "list expected" => "expected an array. Check the unique or every pointer",
                    "incomplete DNS result" => "incomplete result. Check total and pagination",
                    "unmatched DNS result" => "every failed. A record did not match the filter",
                    "ambiguous DNS result" => "unique failed. More than one record matched",
                    "no matching DNS record" => "unique failed. No record matched the filter",
                    "missing DNS status" => "poll failed. Check the status pointer and type",
                    "DNS action failed" => "poll returned the configured failure status",
                    "DNS action timed out" => "poll timed out. Check the success value",
                    "provider omitted record identifier" => {
                        "capture failed. Check the JSON pointer for the record ID"
                    }
                    "invalid provider identifier" => {
                        "capture failed. Expected a short string ID or unsigned integer"
                    }
                    "record already exists or could not be checked" => {
                        "missing check expected HTTP 404. Check for an existing record"
                    }
                    "DNS response too large" => "response too large. Narrow the query",
                    "cannot read DNS API response" => "could not read the DNS API response",
                    "unknown placeholder" => {
                        "unresolved placeholder. Check credential fields and earlier captures"
                    }
                    "invalid DNS path" | "invalid path argument" => {
                        "invalid path after substitution. Check path parameters"
                    }
                    "invalid DNS header" | "unsafe or duplicate header" => {
                        "check headers for duplicates or invalid characters"
                    }
                    "invalid Basic login" => "check the Basic authentication fields",
                    _ if error.is::<std::num::ParseIntError>() => {
                        "expected an unsigned number. Check $integer fields"
                    }
                    _ if response.is_some() => "check response format and field mappings",
                    _ => "check endpoint, authentication and request template",
                },
            ),
        };
        Self {
            phase,
            step,
            status,
            hint,
        }
    }
}

impl fmt::Display for StepFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.phase)?;
        if let Some((index, method)) = self.step {
            write!(out, "[{index}] · {method}")?;
        }
        if let Some(status) = self.status {
            write!(out, " · HTTP {status}")?;
        }
        write!(out, " · {}", self.hint)?;
        if self.phase == "delete" {
            write!(out, ". TXT cleanup was not confirmed. Check the zone")?;
        }
        Ok(())
    }
}
impl std::error::Error for StepFailure {}
