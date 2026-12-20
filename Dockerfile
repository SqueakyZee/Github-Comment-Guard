FROM node:24-bookworm-slim

LABEL "repository"="https://github.com/SqueakyZee/Github-Comment-Guard"
LABEL "homepage"="https://github.com/SqueakyZee/Github-Comment-Guard"
LABEL "maintainer"="SqueakyZee"

WORKDIR /app

COPY package.json package-lock.json ./
COPY src ./src
COPY rules ./rules

RUN npm ci --omit=dev --ignore-scripts

ENTRYPOINT ["node", "/app/src/index.js"]