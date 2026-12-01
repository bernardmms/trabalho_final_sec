// Sobe os dois servidores: cliente (3000) e Authorization Server (3001).
// Uso: bun run src/index.ts
// Modo vulnerável: VULN_MODE=true bun run src/index.ts

import { config, modeLabel } from "./config";
import { createClient } from "./client";
import { createIdp } from "./idp";

const idp = createIdp();
const client = createClient();

const asServer = Bun.serve({
  port: config.asPort,
  fetch: idp.fetch,
});

const clientServer = Bun.serve({
  port: config.clientPort,
  fetch: client.fetch,
});

console.log("======================================================");
console.log(` Laboratório OAuth2/OIDC - modo ${modeLabel()}`);
console.log("======================================================");
console.log(` Cliente .......... ${config.clientBase}  (porta ${clientServer.port})`);
console.log(` Autorizador ...... ${config.asBase}  (porta ${asServer.port})`);
console.log(` client_id ........ ${config.clientId}`);
console.log(` redirect_uri ..... ${config.redirectUri}`);
console.log(` escopos .......... ${config.vuln ? config.scopesVuln : `${config.scopesSafeUser} / ${config.scopesSafeAdmin} (admin)`}`);
console.log(` VULN_MODE ........ ${config.vuln}`);
console.log("======================================================");
console.log(" Abra o cliente no navegador e clique em 'Entrar como user'.");
