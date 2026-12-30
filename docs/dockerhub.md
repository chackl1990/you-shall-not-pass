---
aliases:
  - "Using a Rust container image"
tags:
  - ysnp/setup
---

# Using a Rust container image

[Handbook](README.md) · [Local installation](rust-migration.md) · [Updates](updates.md)

The normal `rust-dev` deployment builds locally with `./install.sh`. No image is published when this branch is pushed. Use the procedure below only if your release operator has supplied a verified Rust image with the required architecture and runtime layout. Older Ruby tags use a different entrypoint and storage layout.

## Run an image without Git

Use a private working directory on a supported Linux Docker host. Copy [compose.dockerhub.yaml](../compose.dockerhub.yaml) from the matching revision as `compose.yaml`. Set `YSNP_IMAGE` to the exact trusted repository and digest, such as `registry.example.org/team/gateway@sha256:<digest>`, in the private project environment. Select `YSNP_DATA_DIR` explicitly for existing storage. The default is `./data`. Check the directory before starting, since Docker can create a missing bind path.

Keep ports 81 and 82 on trusted networks. Publish both TCP and UDP for client HTTP/3 and add any stream ports. Confirm Landlock ABI 3 or later and seccomp support. Keep the read-only root, restricted capabilities, no-new-privileges policy and tmpfs configuration.

```sh
docker compose config --quiet
docker compose pull gate
docker compose up -d --no-build gate
docker compose ps gate
docker compose logs --tail 30 gate
docker compose exec gate /usr/local/bin/ysnp-management healthcheck
docker compose exec gate /usr/local/bin/ysnp-management isolation
```

Compare the certificate fingerprint in a trusted terminal. On a new installation only, follow [First administrator](../README.md#first-administrator). For existing Ruby storage follow the [offline preparation](rust-migration.md#use-existing-ruby-data) before starting a replacement service.

## Storage and upgrades

Retain the Compose project name, verified image digest, storage path, named volumes, secret mounts, port bindings and custom overlays. The application stores the SQLite database, key, certificate files, backups and logs in `/data`. The private volumes for updates, console and gateway state are separate. Never run two writers against the same installation.

Before switching digests, verify a [backup](backup.md) and review any [selected application or Angie patch](updates.md#persistence-and-recovery). Record the old image and the exact Compose settings. Set the new verified digest in the same project, pull it and recreate `gate` with the commands above. Recheck TLS, sign-in rules, streams and monitoring before restoring public access.

The source-based `./upgrade.sh` builds the local image from a checkout. For this image-only procedure use the supplied digest and Compose file. A signed application update is a separate operation with its own [verification requirements](updates.md#prepare-and-restart).

## Publication status

No registry publication is part of the local test workflow. A release operator must verify the image source, architecture, digest, official Angie packages and deployment checks for each platform. The [offline application signer](updates.md#offline-application-signing) produces signed application assets only.
