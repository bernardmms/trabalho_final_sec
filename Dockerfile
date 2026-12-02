# Imagem do laboratório OAuth2/OIDC.
# Estágio 1 compila o binário com o Bun; estágio 2 leva só o binário para uma
# imagem mínima, sem toolchain.

FROM oven/bun:1.4 AS build
WORKDIR /app
COPY package.json ./
COPY src ./src
RUN bun build --compile --target=bun-linux-x64 --outfile /app/lab-oauth2 src/index.ts

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=build /app/lab-oauth2 /app/lab-oauth2
ENV VULN_MODE=false \
    CLIENT_PORT=3000 \
    AS_PORT=3002
EXPOSE 3000 3002
CMD ["/app/lab-oauth2"]
