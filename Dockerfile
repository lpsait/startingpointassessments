FROM node:22-slim
WORKDIR /app
COPY server.js package.json ./
COPY public ./public
ENV DATA_DIR=/data PORT=3000
EXPOSE 3000
CMD ["node", "--no-warnings", "server.js"]
