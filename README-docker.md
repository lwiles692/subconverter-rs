# subconverter Docker

Build and run the Safe Rust `subconverter` container using the multi-stage [Dockerfile](./Dockerfile) at the repository root.

## Build Locally

```bash
docker build -t subconverter:latest .
```

Optionally inject a custom version string:

```bash
docker build \
  --build-arg SUBCONVERTER_VERSION="v0.9.0-$(git rev-parse --short HEAD)" \
  -t subconverter:latest .
```

## Run

```bash
docker run -d --restart=always -p 25500:25500 subconverter:latest
curl http://localhost:25500/version
```

Or with Docker Compose:

```yaml
services:
  subconverter:
    build: .
    container_name: subconverter
    ports:
      - "25500:25500"
    restart: always
```

## Custom Configuration

The runtime image keeps configuration files, templates, rulesets, and snippets under `/base`:

```dockerfile
FROM subconverter:latest
COPY replacements/ /base/
EXPOSE 25500
```

To reload a preference file over HTTP:

```bash
curl -F "data=@newpref.ini" "http://localhost:25500/updateconf?type=form&token=password"
```
