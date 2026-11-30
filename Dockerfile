FROM node:22-alpine

WORKDIR /app

COPY . /app

EXPOSE 3090

CMD ["node", "/app/server.js"]
