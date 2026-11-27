# Use Node 22 LTS with native sqlite support
FROM node:22-alpine

WORKDIR /app

# Install deps first for caching
COPY package*.json ./
RUN npm ci --omit=dev

# Copy source
COPY server.js ./
COPY views/ ./views/

# Create data directory
RUN mkdir -p data

# Expose port
EXPOSE 3000

# Run
CMD ["node", "server.js"]