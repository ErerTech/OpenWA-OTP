FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json ./
RUN npm install --no-audit --no-fund

COPY . .
RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
ENV OPENWA_DATA_DIR=/data

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY --from=builder /app/src ./src
COPY --from=builder /app/dist ./dist

RUN mkdir -p /data/auth_info && chown -R node:node /app /data
USER node

EXPOSE 3000
CMD ["node", "src/index.js"]
