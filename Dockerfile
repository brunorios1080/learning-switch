FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iputils-ping tcpdump \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY switch.py lab.sh ./
ENTRYPOINT ["bash", "/lab/lab.sh"]
CMD ["demo"]
