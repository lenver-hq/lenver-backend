FROM node:24-alpine AS production-dependencies

WORKDIR /app

COPY package.json package-lock.json ./

RUN npm ci --omit=dev

FROM node:24-alpine AS build-dependencies

WORKDIR /app

COPY package.json package-lock.json ./

RUN npm ci

FROM build-dependencies AS build

COPY . .

RUN npm run build

FROM node:24-alpine AS runtime

WORKDIR /app

COPY package.json package-lock.json ./
COPY --from=production-dependencies /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist

CMD ["node", "dist/main.js"]
