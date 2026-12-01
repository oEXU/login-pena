import assert from "node:assert/strict"
import { createHmac } from "node:crypto"
import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"

const projectRoot = resolve(fileURLToPath(new URL("../..", import.meta.url)))
const envText = readFileSync(resolve(projectRoot, ".env"), "utf8")
const env = Object.fromEntries(envText.split(/\r?\n/).flatMap((line) => {
  const match = line.match(/^([A-Z0-9_]+)=(.*)$/)
  if (!match) return []
  const value = match[2].startsWith("'") && match[2].endsWith("'")
    ? match[2].slice(1, -1).replace(/\\n/g, "\n")
    : match[2]
  return [[match[1], value]]
}))

const api = (env.VITE_AUTH_API_URL || "http://localhost:8080/api").replace(/\/$/, "")
const cookies = new Map()
let csrfToken

function cookieHeader() {
  return [...cookies].map(([key, value]) => `${key}=${value}`).join("; ")
}

function keepCookies(response) {
  const lines = response.headers.getSetCookie?.() ?? []
  for (const line of lines) {
    const [pair] = line.split(";", 1)
    const separator = pair.indexOf("=")
    if (separator > 0) cookies.set(pair.slice(0, separator), pair.slice(separator + 1))
  }
  return lines
}

async function request(path, method = "GET", body) {
  if (body !== undefined) {
    const csrfResponse = await fetch(`${api}/auth/csrf`, { headers: { Cookie: cookieHeader() } })
    keepCookies(csrfResponse)
    assert.equal(csrfResponse.status, 200, "fresh CSRF token should be available before each write")
    csrfToken = (await csrfResponse.json()).token
  }
  const headers = { Cookie: cookieHeader() }
  const options = { method, headers }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json"
    headers["X-XSRF-TOKEN"] = csrfToken
    options.body = JSON.stringify(body)
  }
  const response = await fetch(`${api}${path}`, options)
  const setCookies = keepCookies(response)
  const text = await response.text()
  let data = {}
  try { data = text ? JSON.parse(text) : {} } catch { /* Preserve status-only diagnostics. */ }
  return { response, data, setCookies }
}

function totp(secret, atSeconds = Math.floor(Date.now() / 1000)) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  let buffer = 0, bits = 0
  const bytes = []
  for (const character of secret.replace(/=+$/, "").toUpperCase()) {
    const value = alphabet.indexOf(character)
    assert.notEqual(value, -1, "TEST_ADMIN_TOTP_SECRET is not Base32")
    buffer = (buffer << 5) | value
    bits += 5
    if (bits >= 8) { bytes.push((buffer >> (bits - 8)) & 255); bits -= 8 }
  }
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(atSeconds / 30)))
  const digest = createHmac("sha1", Buffer.from(bytes)).update(counter).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = ((digest[offset] & 0x7f) << 24) | ((digest[offset + 1] & 0xff) << 16)
    | ((digest[offset + 2] & 0xff) << 8) | (digest[offset + 3] & 0xff)
  return String(binary % 1_000_000).padStart(6, "0")
}

async function waitForFreshTimeStep() {
  const seconds = Math.floor(Date.now() / 1000)
  const delay = (30 - (seconds % 30) + 1) * 1000
  await new Promise((resolve) => setTimeout(resolve, delay))
}

let csrf
for (let attempt = 0; attempt < 60; attempt++) {
  try {
    csrf = await request("/auth/csrf")
    if (csrf.response.status === 200) break
  } catch { /* The service may still be starting after compose up. */ }
  await new Promise((resolve) => setTimeout(resolve, 1000))
}
assert.ok(csrf, "service should start within 60 seconds")
assert.equal(csrf.response.status, 200, "CSRF endpoint must be available")
csrfToken = csrf.data.token
assert.ok(csrfToken, "CSRF token must be returned")

const identified = await request("/auth/identify", "POST", { email: "admin@admin.com" })
assert.equal(identified.response.status, 200, "identify should return a challenge")
assert.ok(identified.data.challengeId)
assert.equal(identified.data.expiresInSeconds, 300)
assert.equal(identified.data.message, "Informe o código do seu aplicativo autenticador")

const unknown = await request("/auth/identify", "POST", { email: "missing-user@example.invalid" })
assert.equal(unknown.response.status, 200, "unknown e-mail gets the same HTTP status")
assert.equal(unknown.data.message, identified.data.message)
assert.equal(unknown.data.expiresInSeconds, identified.data.expiresInSeconds)
assert.deepEqual(Object.keys(unknown.data).sort(), Object.keys(identified.data).sort())

await waitForFreshTimeStep()
const login = await request("/auth/verify-2fa", "POST", {
  challengeId: identified.data.challengeId,
  code: totp(env.TEST_ADMIN_TOTP_SECRET),
})
assert.equal(login.response.status, 200, "valid TOTP should create a session")
const authCookies = login.setCookies.filter((line) => /^(PENA_ACCESS|PENA_REFRESH)=/.test(line))
assert.equal(authCookies.length, 2, "access and refresh cookies should be set")
for (const line of authCookies) {
  assert.match(line, /HttpOnly/i)
  assert.match(line, /Secure/i)
  assert.match(line, /SameSite=Strict/i)
}
const originalRefresh = cookies.get("PENA_REFRESH")

const me = await request("/auth/me")
assert.equal(me.response.status, 200, "access cookie should authenticate protected route")
assert.equal(me.data.email, "admin@admin.com")

const refresh = await request("/auth/refresh", "POST", {})
if (refresh.response.status !== 200) console.log("Refresh smoke response:", refresh.response.status, refresh.data,
  "CSRF cookie present:", cookies.has("XSRF-TOKEN"), "CSRF cookie matches body:", cookies.get("XSRF-TOKEN") === csrfToken)
assert.equal(refresh.response.status, 200, "refresh should rotate")
assert.notEqual(cookies.get("PENA_REFRESH"), originalRefresh)
assert.equal((await request("/auth/me")).response.status, 200)

cookies.set("PENA_REFRESH", originalRefresh)
const replay = await request("/auth/refresh", "POST", {})
assert.equal(replay.response.status, 401, "reused refresh token should be rejected")
assert.equal((await request("/auth/me")).response.status, 401, "refresh reuse revokes access for the token family")

await waitForFreshTimeStep()
const adminChallenge = await request("/auth/identify", "POST", { email: "admin@admin.com" })
const adminLogin = await request("/auth/verify-2fa", "POST", {
  challengeId: adminChallenge.data.challengeId,
  code: totp(env.TEST_ADMIN_TOTP_SECRET),
})
assert.equal(adminLogin.response.status, 200, "admin can sign in to invite users")

const inviteEmail = `smoke-${Date.now()}@example.com`
const invited = await request("/admin/invites", "POST", { email: inviteEmail })
assert.equal(invited.response.status, 202, "admin invitation should be accepted")

const mailbox = await fetch("http://localhost:8025/api/v1/messages?start=0&limit=100").then((response) => response.json())
const emailMessage = mailbox.messages?.find((message) => JSON.stringify(message).includes(inviteEmail))
assert.ok(emailMessage, "invitation should reach the local Mailpit inbox")
const messageId = emailMessage.ID ?? emailMessage.id
const emailDetail = await fetch(`http://localhost:8025/api/v1/message/${encodeURIComponent(messageId)}`).then((response) => response.json())
const emailBody = [emailDetail.Text, emailDetail.text, emailDetail.HTML, emailDetail.html].filter(Boolean).join("\n")
const inviteToken = emailBody.match(/#([A-Za-z0-9_-]{43})/)?.[1]
assert.ok(inviteToken, "invite link should contain an opaque 256-bit token in its URL fragment")

const setup = await request("/2fa/setup", "POST", { inviteToken })
assert.equal(setup.response.status, 200, "valid invite should return TOTP setup")
assert.match(setup.data.qrCodeDataUrl, /^data:image\/png;base64,/)
const enrolledSecret = new URL(setup.data.otpauthUri).searchParams.get("secret")
const confirmed = await request("/2fa/confirm", "POST", { inviteToken, code: totp(enrolledSecret) })
assert.equal(confirmed.response.status, 200, "valid TOTP should confirm enrollment")
assert.equal(confirmed.data.recoveryCodes.length, 10)
assert.equal((await request("/2fa/setup", "POST", { inviteToken })).response.status, 401,
  "a consumed invite must not be reused")

const invitedChallenge = await request("/auth/identify", "POST", { email: inviteEmail })
assert.equal(invitedChallenge.data.message, identified.data.message)
await waitForFreshTimeStep()
const invitedLogin = await request("/auth/verify-2fa", "POST", {
  challengeId: invitedChallenge.data.challengeId,
  code: totp(enrolledSecret),
})
assert.equal(invitedLogin.response.status, 200, "enrolled user can sign in with TOTP")
assert.equal((await request("/auth/me")).data.email, inviteEmail)

const recoveryChallenge = await request("/auth/identify", "POST", { email: inviteEmail })
const recoveryLogin = await request("/auth/verify-2fa", "POST", {
  challengeId: recoveryChallenge.data.challengeId,
  code: confirmed.data.recoveryCodes[0],
})
assert.equal(recoveryLogin.response.status, 200, "recovery codes should work once")
const reusedRecoveryChallenge = await request("/auth/identify", "POST", { email: inviteEmail })
assert.equal((await request("/auth/verify-2fa", "POST", {
  challengeId: reusedRecoveryChallenge.data.challengeId,
  code: confirmed.data.recoveryCodes[0],
})).response.status, 401, "a consumed recovery code must not be reused")

console.log("Smoke test passed: CSRF, generic identify, TOTP, cookies, protected route, refresh reuse, invitation, enrollment, one-time recovery.")
