FROM node:22-alpine

# su-exec drops root after fixing ownership of the data folder
RUN apk add --no-cache su-exec tini

# Clau has no npm dependencies, only Node's standard library
COPY web /opt/clau
RUN chmod 755 /opt/clau/entrypoint.sh && rm -rf /opt/clau/test

ENV NODE_ENV=production \
    PORT=3000 \
    CLAU_PUBLIC_PORT=3001 \
    CLAU_DATA=/data

EXPOSE 3000 3001
VOLUME /data

ENTRYPOINT ["/sbin/tini", "--", "/opt/clau/entrypoint.sh"]
CMD ["node", "/opt/clau/server.js"]
