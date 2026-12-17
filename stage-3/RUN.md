# Exposure — Stage 3

Build and start the service from this directory (`stage-3/`, defaulting `PORT` to `8080`):

```sh
docker build -t exposure-stage3 . && docker run -d --name exposure-stage3 -e PORT=${PORT:-8080} -p ${PORT:-8080}:${PORT:-8080} exposure-stage3
```

Isolated `--network none` boot (no outbound network):

```sh
docker run -d --name exposure-stage3 --network none -e PORT=${PORT:-8080} exposure-stage3
```

Health check inside the container:

```sh
docker exec exposure-stage3 python3 -c "import os, urllib.request; r = urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8080\")}/health'); print(r.status)"
```

Stop and remove the running container:

```sh
docker rm -f exposure-stage3
```
