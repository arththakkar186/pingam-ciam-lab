FROM node:22.12.0-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY server.js .
USER node
EXPOSE 3002
CMD ["node", "server.js"]
