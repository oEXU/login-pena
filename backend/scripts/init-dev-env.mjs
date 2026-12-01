import { generateKeyPairSync, randomBytes } from "node:crypto"
import { existsSync, writeFileSync } from "node:fs"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"

const projectRoot = resolve(fileURLToPath(new URL("../..", import.meta.url)))
const envPath = resolve(projectRoot, ".env")
if (existsSync(envPath)) {
  throw new Error(".env already exists; move it aside before generating new development secrets.")
}

const { privateKey, publicKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
  publicKeyEncoding: { type: "spki", format: "pem" },
})

const hex = (bytes = 32) => randomBytes(bytes).toString("hex")
const base64 = (bytes = 32) => randomBytes(bytes).toString("base64")
function base32(bytes = randomBytes(20)) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  let buffer = 0
  let bits = 0
  let encoded = ""
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte
    bits += 8
    while (bits >= 5) {
      encoded += alphabet[(buffer >> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) encoded += alphabet[(buffer << (5 - bits)) & 31]
  return encoded
}
const pemValue = (pem) => `'${pem.trim().replace(/\r?\n/g, "\\n")}'`

const env = [
  "SPRING_PROFILES_ACTIVE=dev",
  "AUTH_ALLOWED_ORIGINS=http://localhost:5173",
  "AUTH_FRONTEND_URL=http://localhost:5173",
  "AUTH_ISSUER=https://auth.penapay.local",
  "VITE_AUTH_API_URL=http://localhost:8080/api",
  `POSTGRES_BOOTSTRAP_PASSWORD=${hex()}`,
  "APP_DB_USER=pena_app",
  `APP_DB_PASSWORD=${hex()}`,
  "MIGRATION_DB_USER=pena_migrator",
  `MIGRATION_DB_PASSWORD=${hex()}`,
  `REDIS_PASSWORD=${hex()}`,
  `AUTH_ENCRYPTION_KEY=${base64()}`,
  `AUTH_JWT_PRIVATE_KEY=${pemValue(privateKey)}`,
  `AUTH_JWT_PUBLIC_KEY=${pemValue(publicKey)}`,
  `TEST_ADMIN_TOTP_SECRET=${base32()}`,
  "",
].join("\n")

writeFileSync(envPath, env, { encoding: "utf8", mode: 0o600, flag: "wx" })
console.log("Generated local .env secrets. Keep this file out of version control.")
