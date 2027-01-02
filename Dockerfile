FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY server.js a2a-router.js agent-readiness.js analytics.js sentry.js tesla-fleet.js tesla-intelligence.js waitlist.js ./
COPY public ./public
ENV NODE_ENV=production
# Load the production module graph inside the image. The entry point only listens when run directly.
RUN node --input-type=module -e "import './server.js'"
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:${PORT:-3000}/health || exit 1
CMD ["node", "server.js"]
