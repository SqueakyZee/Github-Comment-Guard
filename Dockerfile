FROM node:24-bookworm-slim

LABEL "repository"="https://github.com/SqueakyZee/Github-Comment-Guard"
LABEL "homepage"="https://github.com/SqueakyZee/Github-Comment-Guard"
LABEL "maintainer"="SqueakyZee"

WORKDIR /app

COPY src ./src
COPY default-rules ./default-rules

ENTRYPOINT ["node", "/app/src/index.js"]
