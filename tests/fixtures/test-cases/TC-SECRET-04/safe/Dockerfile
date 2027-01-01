FROM node:22-slim
WORKDIR /app
COPY . .
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci
CMD ["node", "mailer.js"]
