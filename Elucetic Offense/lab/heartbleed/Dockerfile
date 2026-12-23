# Deliberately Heartbleed-vulnerable (CVE-2014-0160) target for the Elucetic lab.
# Builds OpenSSL 1.0.1f and a tiny TLS server linked against it, so Elucetic's
# sslyze/nuclei engines detect the flaw and the Metasploit verification action
# can confirm it live. For disposable, local lab use only — never expose it.
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential git perl ca-certificates openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /b
RUN git clone --depth 1 --branch OpenSSL_1_0_1f https://github.com/openssl/openssl.git osrc
WORKDIR /b/osrc
# -fcommon: old code relies on common symbols that modern gcc rejects by default.
# The app/test link step fails on modern ld, but the libraries build first.
RUN ./config shared -fcommon -d && (make || true) && test -f libssl.so.1.0.0
WORKDIR /b
COPY hbserver.c .
RUN gcc hbserver.c -o /hbserver -I osrc/include -L osrc -lssl -lcrypto
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout /key.pem -out /cert.pem -days 3650 -subj "/CN=hb.lab"

FROM debian:bookworm-slim
COPY --from=build /hbserver /hbserver
COPY --from=build /b/osrc/libssl.so.1.0.0 /usr/local/lib/
COPY --from=build /b/osrc/libcrypto.so.1.0.0 /usr/local/lib/
COPY --from=build /key.pem /key.pem
COPY --from=build /cert.pem /cert.pem
RUN ldconfig
ENV LD_LIBRARY_PATH=/usr/local/lib PORT=443
EXPOSE 443
CMD ["/hbserver"]
