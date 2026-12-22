# Alpine 3.22 ships OpenSSL 3.5, which supports X25519MLKEM768
FROM alpine:3.22
RUN apk add --no-cache nodejs openssl \
  && openssl version
WORKDIR /app
COPY server.js index.html ./
ENV PORT=80
USER nobody
EXPOSE 80
CMD ["node", "server.js"]
