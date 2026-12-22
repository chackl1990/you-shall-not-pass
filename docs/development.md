# Test a checkout with the published image

Use a trusted checkout on a Linux Docker host with Compose 2.24.4 or newer for the port override. The container runs the local code as root. Restrict access to the test ports at the firewall before starting. The default development ports are HTTP 28080, HTTPS 28443 and management HTTPS 28081. Change the left side in compose.dev.yaml if needed.

Run these commands from the repository root in a dedicated shell. Authenticate Docker to ghcr.io with package read access first. Use a matching release image if your checkout needs a specific version.

```sh
export COMPOSE_PROJECT_NAME=ysnp-dev
export COMPOSE_FILE=compose.yaml:compose.dev.yaml
export YSNP_IMAGE=ghcr.io/chackl1990/you-shall-not-pass:latest
docker compose pull gate
docker compose up -d --no-build --pull never
docker compose logs gate
```

Open https://SERVER-IP:28081 and follow the first-run instructions in the README. Keep the setup token private. This instance starts with a separate ./data-dev directory. Never point two instances at the same data. The original /tmp RAM mount remains in effect.

## Edit and test

Keep the three exports active for all development commands. Repeat them when opening a new shell.

```sh
docker compose restart gate
docker compose logs --tail 50 gate
```

- Edit Ruby files in lib, bin, providers or nginx and restart gate. Restart after catalog and template edits too. The sign-in pages are compiled on startup.
- Refresh the browser after editing existing JS or CSS files. Restart for newly added files.
- Re-run the up command after changing mounts or ports. Changes to gems, Ruby, Nginx modules or bundled Tabler assets require a matching image.
- Run `docker compose down` in the same shell to stop the test project. The test data remains. Close that shell before managing your normal installation.

## How the mounts work

The development override mounts bin, views, nginx, providers and catalog read-only under /app. It mounts lib and public read-only under /src. At startup bin/dev copies the Ruby source into a temporary RAM filesystem at /app/lib and regenerates portal_templates.rb there. It links local web assets into /app/public while retaining the image's Tabler files. Mounting the whole checkout over /app would hide generated files and bundled assets.
