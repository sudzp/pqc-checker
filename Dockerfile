# Alpine 3.22 ships OpenSSL 3.5, which supports X25519MLKEM768
FROM alpine:3.22
RUN apk add --no-cache nodejs openssl
WORKDIR /app
COPY server.js index.html ./
USER nobody
EXPOSE 3000
CMD ["node", "server.js"]
