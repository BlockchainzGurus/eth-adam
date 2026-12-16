# syntax=docker/dockerfile:1
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm install --no-audit --no-fund

FROM deps AS dev
COPY . .
RUN chown -R node:node /app
USER node
ENV PORT=3000
EXPOSE 3000
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "3000"]

FROM deps AS builder
COPY . .
RUN npm run build

FROM node:22-alpine AS prod
WORKDIR /app
COPY --from=builder /app/build ./build
COPY --from=builder /app/package.json ./
USER node
ENV PORT=3000
EXPOSE 3000
CMD ["node", "build/index.js"]
