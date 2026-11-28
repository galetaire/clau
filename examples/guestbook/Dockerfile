# Build from the repository root, so the image gets Clau's verifier:
#   docker build -f examples/guestbook/Dockerfile -t guestbook .
FROM node:22-alpine

# su-exec drops root after giving the data folder to the node user
RUN apk add --no-cache su-exec tini

COPY examples/guestbook /opt/guestbook
COPY docker/web/lib/auth.js docker/web/lib/dns.js /opt/guestbook/lib/

ENV NODE_ENV=production \
    PORT=4800 \
    GUESTBOOK_DATA=/data

EXPOSE 4800
VOLUME /data

ENTRYPOINT ["/sbin/tini", "--"]
# A bind-mounted /data is created as root: hand it to node, then run as node
CMD ["sh", "-c", "mkdir -p /data && chown node:node /data && exec su-exec node node /opt/guestbook/server.js"]
