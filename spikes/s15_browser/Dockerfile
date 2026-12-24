# S15 spike image: Chromium + Playwright MCP, as kennel's browser container would hold them.
# Unpinned on purpose (the spike records the versions it got); kennel's real image pins them.
FROM node:22-bookworm-slim
WORKDIR /opt/pw
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright NPM_CONFIG_UPDATE_NOTIFIER=false
RUN npm init -y >/dev/null \
 && npm install --no-audit --no-fund --loglevel=error @playwright/mcp@latest @modelcontextprotocol/sdk@latest \
 && (npx --no-install playwright install --with-deps chromium || npx --no-install playwright-core install --with-deps chromium) \
 && chmod -R a+rX /ms-playwright \
 && npm ls --depth=0 2>/dev/null | sed 's/^/s15-version: /'
COPY app.mjs relay.mjs probe.mjs mcp.mjs config.json /opt/pw/
