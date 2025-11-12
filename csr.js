import forge from 'node-forge';

// ---- Hardcoded SSL order JSON ----
const sslOrder = {
  account_key: "956a55bf50dc",
  secret_key: "ewNm2TQXdz8Hhw==",
  product: "101",
  period: "365",
  server_software: "15",
  domains: {
    "primary-domain.com": { dcv: "admin@primary-domain.com" },
    "subdomain.primary-domain.com": { dcv: "cname_csr_hash" },
    "*.wild.primary-domain.com": { dcv: "http_csr_hash" },
  },
};

// ---- Extract SAN domains ----
const domains = Object.keys(sslOrder.domains);
const commonName = domains[0]; // First domain as CN

// ---- Generate RSA keypair ----
const keys = forge.pki.rsa.generateKeyPair(2048);

// ---- Create CSR ----
const csr = forge.pki.createCertificationRequest();
csr.publicKey = keys.publicKey;

// ---- CSR Subject ----
csr.setSubject([
  { name: 'commonName', value: commonName },
  { name: 'countryName', value: 'US' },
  { shortName: 'ST', value: 'Texas' },
  { name: 'localityName', value: 'Houston' },
  { name: 'organizationName', value: 'My Company LLC' },
  { shortName: 'OU', value: 'IT Department' },
]);

// ---- Add SAN extension ----
csr.setAttributes([
  {
    name: 'extensionRequest',
    extensions: [
      {
        name: 'subjectAltName',
        altNames: domains.map((d) => ({
          type: 2, // DNS
          value: d,
        })),
      },
    ],
  },
]);

// ---- Sign CSR ----
csr.sign(keys.privateKey);

// ---- Convert to PEM ----
const pemCSR = forge.pki.certificationRequestToPem(csr);
const pemPrivateKey = forge.pki.privateKeyToPem(keys.privateKey);

// ---- Print results ----
console.log("✅ CSR Generated Successfully\n");
console.log("-----BEGIN CERTIFICATE REQUEST-----");
console.log(pemCSR);
console.log("-----END CERTIFICATE REQUEST-----\n");

console.log("✅ Private Key:\n");
console.log(pemPrivateKey);

// ---- Optional: save to files ----
// import fs from 'fs';
// fs.writeFileSync('csr.pem', pemCSR);
// fs.writeFileSync('privateKey.pem', pemPrivateKey);
