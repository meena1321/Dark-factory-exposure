# Exposure — Stage 4

Build and start the service from this directory (`stage-4/`, defaulting `PORT` to `8080`):

```sh
docker build -t exposure-stage4 . && docker run -d --name exposure-stage4 -e PORT=${PORT:-8080} -p ${PORT:-8080}:${PORT:-8080} exposure-stage4
```

Isolated `--network none` boot (no outbound network):

```sh
docker run -d --name exposure-stage4 --network none -e PORT=${PORT:-8080} exposure-stage4
```

Health check inside the container:

```sh
docker exec exposure-stage4 python3 -c "import os, urllib.request; r = urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/health'); print(r.status)"
```

Stop and remove the running container:

```sh
docker rm -f exposure-stage4
```
