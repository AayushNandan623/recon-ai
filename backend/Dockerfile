FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV GOBIN=/usr/local/bin
ENV PATH=$PATH:/usr/local/go/bin

RUN apt-get update && apt-get install -y \
    python3 python3-dev python3-pip curl wget git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN wget -q https://go.dev/dl/go1.22.3.linux-amd64.tar.gz \
    && tar -C /usr/local -xzf go1.22.3.linux-amd64.tar.gz \
    && rm go1.22.3.linux-amd64.tar.gz

RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
RUN go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest
RUN go install github.com/tomnomnom/assetfinder@latest

WORKDIR /app
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin reconai \
    && mkdir -p /app/data /app/artifacts \
    && chown -R reconai:reconai /app /home/reconai
RUN curl -fsSL -o /app/data/fingerprints.json \
    https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json \
    || true

COPY requirements.txt .
RUN pip3 install --no-cache-dir -r requirements.txt
COPY . .
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
    && chown -R reconai:reconai /app /home/reconai
ENV HOME=/home/reconai
USER reconai
CMD ["/entrypoint.sh"]
