"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __commonJS = (cb, mod) => function __require() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __reExport = (target, mod, secondTarget) => (__copyProps(target, mod, "default"), secondTarget && __copyProps(secondTarget, mod, "default"));
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// ../sdks/javascript/src/errors.js
var require_errors = __commonJS({
  "../sdks/javascript/src/errors.js"(exports2) {
    "use strict";
    Object.defineProperty(exports2, "__esModule", { value: true });
    exports2.RateLimitError = exports2.DecryptionError = exports2.ValidationError = exports2.NotFoundError = exports2.ForbiddenError = exports2.AuthenticationError = exports2.CredentialsError = void 0;
    var CredentialsError2 = class extends Error {
      statusCode;
      code;
      constructor(message, statusCode = 0, code = "CREDENTIALS_ERROR") {
        super(message);
        this.name = this.constructor.name;
        this.statusCode = statusCode;
        this.code = code;
      }
    };
    exports2.CredentialsError = CredentialsError2;
    var AuthenticationError = class extends CredentialsError2 {
      constructor(message, statusCode = 401) {
        super(message, statusCode, "AUTHENTICATION_ERROR");
      }
    };
    exports2.AuthenticationError = AuthenticationError;
    var ForbiddenError = class extends CredentialsError2 {
      constructor(message, statusCode = 403) {
        super(message, statusCode, "FORBIDDEN");
      }
    };
    exports2.ForbiddenError = ForbiddenError;
    var NotFoundError = class extends CredentialsError2 {
      constructor(message, statusCode = 404) {
        super(message, statusCode, "NOT_FOUND");
      }
    };
    exports2.NotFoundError = NotFoundError;
    var ValidationError = class extends CredentialsError2 {
      constructor(message, statusCode = 400) {
        super(message, statusCode, "VALIDATION_ERROR");
      }
    };
    exports2.ValidationError = ValidationError;
    var DecryptionError = class extends CredentialsError2 {
      constructor(message, statusCode = 422) {
        super(message, statusCode, "DECRYPTION_ERROR");
      }
    };
    exports2.DecryptionError = DecryptionError;
    var RateLimitError = class extends CredentialsError2 {
      retryAfterSeconds;
      constructor(message, retryAfterSeconds) {
        super(message, 429, "RATE_LIMIT");
        this.retryAfterSeconds = retryAfterSeconds;
      }
    };
    exports2.RateLimitError = RateLimitError;
  }
});

// ../sdks/javascript/src/crypto.js
var require_crypto = __commonJS({
  "../sdks/javascript/src/crypto.js"(exports2) {
    "use strict";
    var __importDefault = exports2 && exports2.__importDefault || function(mod) {
      return mod && mod.__esModule ? mod : { "default": mod };
    };
    Object.defineProperty(exports2, "__esModule", { value: true });
    exports2.API_TOKEN_KEK_INFO = exports2.API_TOKEN_LOCAL_KEK_INFO = exports2.API_TOKEN_LOCAL_KEY_PREFIX = exports2.API_TOKEN_PREFIX = void 0;
    exports2.deriveKek = deriveKek;
    exports2.openGcm = openGcm;
    exports2.sealGcm = sealGcm;
    exports2.unwrapKeyBlob = unwrapKeyBlob;
    exports2.unwrapVaultKeys = unwrapVaultKeys;
    exports2.resolveItemKey = resolveItemKey;
    exports2.decryptItemPayload = decryptItemPayload;
    exports2.encryptExistingItemPayload = encryptExistingItemPayload;
    exports2.encryptNewItemPayload = encryptNewItemPayload;
    var node_crypto_1 = __importDefault(require("node:crypto"));
    var errors_js_1 = require_errors();
    exports2.API_TOKEN_PREFIX = "sf_pat_";
    exports2.API_TOKEN_LOCAL_KEY_PREFIX = "sf_kek_";
    exports2.API_TOKEN_LOCAL_KEK_INFO = "credentials-api-token-kek-v2";
    exports2.API_TOKEN_KEK_INFO = "credentials-api-token-v1";
    var GCM_IV_BYTES = 12;
    var GCM_TAG_BYTES = 16;
    function deriveKek(decryptionKey, kdfSaltB64, info = exports2.API_TOKEN_LOCAL_KEK_INFO) {
      if (!decryptionKey) {
        throw new errors_js_1.DecryptionError("Local decryption key (sf_kek_...) is required to unwrap local-mode keys.", 401);
      }
      const ikm = Buffer.from(decryptionKey, "utf8");
      const salt = Buffer.from(kdfSaltB64, "base64");
      const infoBytes = Buffer.from(info || exports2.API_TOKEN_LOCAL_KEK_INFO, "utf8");
      return Buffer.from(node_crypto_1.default.hkdfSync("sha256", ikm, salt, infoBytes, 32));
    }
    function openGcm(ciphertextB64, ivB64, key) {
      let actualCiphertext = ciphertextB64;
      let actualIv = ivB64;
      if (typeof actualCiphertext === "string" && actualCiphertext.startsWith('{"')) {
        try {
          const parsed = JSON.parse(actualCiphertext);
          if (parsed.ciphertext) {
            actualCiphertext = parsed.ciphertext;
            if (parsed.iv && !actualIv)
              actualIv = parsed.iv;
          }
        } catch {
        }
      }
      const buf = Buffer.from(actualCiphertext, "base64");
      if (buf.length <= GCM_TAG_BYTES) {
        throw new errors_js_1.DecryptionError("Ciphertext is too short to contain a 16-byte AES-GCM auth tag.");
      }
      const iv = Buffer.from(actualIv, "base64");
      if (iv.length !== GCM_IV_BYTES) {
        throw new errors_js_1.DecryptionError(`Invalid AES-GCM IV length: expected ${GCM_IV_BYTES} bytes, got ${iv.length}.`);
      }
      try {
        const decipher = node_crypto_1.default.createDecipheriv("aes-256-gcm", key, iv);
        decipher.setAuthTag(buf.subarray(buf.length - GCM_TAG_BYTES));
        return Buffer.concat([decipher.update(buf.subarray(0, buf.length - GCM_TAG_BYTES)), decipher.final()]);
      } catch (err) {
        throw new errors_js_1.DecryptionError(`AES-256-GCM decryption failed: ${err instanceof Error ? err.message : "authentication mismatch"}`);
      }
    }
    function sealGcm(plaintext, key) {
      const iv = node_crypto_1.default.randomBytes(GCM_IV_BYTES);
      const cipher = node_crypto_1.default.createCipheriv("aes-256-gcm", key, iv);
      const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      return {
        encryptedData: Buffer.concat([body, cipher.getAuthTag()]).toString("base64"),
        iv: iv.toString("base64")
      };
    }
    function unwrapKeyBlob(blobJson, kek) {
      let parsed;
      try {
        parsed = JSON.parse(blobJson);
      } catch {
        throw new errors_js_1.DecryptionError("Wrapped key blob is not valid JSON.");
      }
      if (!parsed?.ciphertext || !parsed?.iv) {
        throw new errors_js_1.DecryptionError("Wrapped key blob is missing ciphertext or iv.");
      }
      return openGcm(parsed.ciphertext, parsed.iv, kek);
    }
    function unwrapVaultKeys(decryptionKey, keys) {
      const info = keys.info || (keys.keyVersion && keys.keyVersion < 2 ? exports2.API_TOKEN_KEK_INFO : exports2.API_TOKEN_LOCAL_KEK_INFO);
      const kek = deriveKek(decryptionKey, keys.kdfSalt, info);
      const vaultKey = unwrapKeyBlob(keys.wrappedVaultKey, kek);
      const privateKeyJson = unwrapKeyBlob(keys.wrappedPrivateKey, kek).toString("utf8");
      let privateJwk;
      try {
        privateJwk = JSON.parse(privateKeyJson);
      } catch {
        throw new errors_js_1.DecryptionError("Unwrapped private key is not valid JWK JSON.");
      }
      const privateKey = node_crypto_1.default.createPrivateKey({ key: privateJwk, format: "jwk" });
      const publicKey = node_crypto_1.default.createPublicKey(privateKey);
      return { vaultKey, privateKey, publicKey };
    }
    function resolveItemKey(encryptedAccountKey, vault) {
      if (encryptedAccountKey) {
        try {
          return node_crypto_1.default.privateDecrypt({
            key: vault.privateKey,
            padding: node_crypto_1.default.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: "sha256"
          }, Buffer.from(encryptedAccountKey, "base64"));
        } catch (err) {
          throw new errors_js_1.DecryptionError(`Failed to unwrap per-item key with RSA-OAEP-SHA256: ${err instanceof Error ? err.message : "decrypt failed"}`);
        }
      }
      return vault.vaultKey;
    }
    function decryptItemPayload(encryptedData, iv, encryptedAccountKey, vault) {
      const itemKey = resolveItemKey(encryptedAccountKey, vault);
      const plaintext = openGcm(encryptedData, iv, itemKey).toString("utf8");
      try {
        return JSON.parse(plaintext);
      } catch {
        throw new errors_js_1.DecryptionError("Decrypted item payload is not valid JSON.");
      }
    }
    function encryptExistingItemPayload(payload, encryptedAccountKey, vault) {
      const itemKey = resolveItemKey(encryptedAccountKey, vault);
      return sealGcm(Buffer.from(JSON.stringify(payload), "utf8"), itemKey);
    }
    function encryptNewItemPayload(payload, vault) {
      const itemKey = node_crypto_1.default.randomBytes(32);
      const { encryptedData, iv } = sealGcm(Buffer.from(JSON.stringify(payload), "utf8"), itemKey);
      const encryptedAccountKey = node_crypto_1.default.publicEncrypt({
        key: vault.publicKey,
        padding: node_crypto_1.default.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256"
      }, itemKey).toString("base64");
      return { encryptedData, iv, encryptedAccountKey };
    }
  }
});

// ../sdks/javascript/src/client.js
var require_client = __commonJS({
  "../sdks/javascript/src/client.js"(exports2) {
    "use strict";
    Object.defineProperty(exports2, "__esModule", { value: true });
    exports2.CredentialsClient = void 0;
    var crypto_js_1 = require_crypto();
    var errors_js_1 = require_errors();
    var UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    var METADATA_PATCH_KEYS = /* @__PURE__ */ new Set(["isFavorite", "folderId"]);
    function normalizeApiRoot(baseUrl) {
      const trimmed = baseUrl.trim().replace(/\/+$/, "");
      if (!trimmed) {
        throw new errors_js_1.ValidationError("baseUrl is required.");
      }
      if (trimmed.endsWith("/api/v1"))
        return trimmed;
      if (trimmed.endsWith("/api"))
        return `${trimmed}/v1`;
      return `${trimmed}/api/v1`;
    }
    function sleep(ms) {
      return new Promise((resolve) => setTimeout(resolve, ms));
    }
    var CredentialsClient2 = class _CredentialsClient {
      apiRoot;
      token;
      decryptionKey;
      timeoutMs;
      maxRetries;
      fetchFn;
      cachedVaultKeys = null;
      constructor(config) {
        const token = (config.token || "").trim();
        if (!token) {
          throw new errors_js_1.AuthenticationError("API token (sf_pat_...) is required.");
        }
        if (token.startsWith(crypto_js_1.API_TOKEN_LOCAL_KEY_PREFIX)) {
          throw new errors_js_1.AuthenticationError("Refusing to send decryption key (sf_kek_...) as bearer token. Pass sf_pat_... as token and sf_kek_... as decryptionKey.");
        }
        if (!token.startsWith(crypto_js_1.API_TOKEN_PREFIX)) {
          throw new errors_js_1.AuthenticationError(`API token must start with ${crypto_js_1.API_TOKEN_PREFIX}.`);
        }
        const decryptionKey = config.decryptionKey?.trim() || void 0;
        if (decryptionKey && !decryptionKey.startsWith(crypto_js_1.API_TOKEN_LOCAL_KEY_PREFIX)) {
          throw new errors_js_1.ValidationError(`decryptionKey must start with ${crypto_js_1.API_TOKEN_LOCAL_KEY_PREFIX}.`);
        }
        this.apiRoot = normalizeApiRoot(config.baseUrl);
        this.token = token;
        this.decryptionKey = decryptionKey;
        this.timeoutMs = config.timeoutMs ?? 3e4;
        this.maxRetries = Math.max(0, config.maxRetries ?? 1);
        this.fetchFn = config.fetchFn ?? globalThis.fetch;
        if (typeof this.fetchFn !== "function") {
          throw new errors_js_1.CredentialsError("globalThis.fetch is unavailable; pass fetchFn in CredentialsClientConfig.");
        }
      }
      /**
       * Builds a client from standard environment variables:
       * - `CREDENTIALS_URL` or `CREDENTIALS_BASE_URL`
       * - `CREDENTIALS_TOKEN` (`sf_pat_...`)
       * - `CREDENTIALS_KEY` (`sf_kek_...`, optional for server-mode tokens)
       */
      static fromEnv(env = process.env) {
        const baseUrl = env.CREDENTIALS_URL || env.CREDENTIALS_BASE_URL || "";
        const token = env.CREDENTIALS_TOKEN || "";
        const decryptionKey = env.CREDENTIALS_KEY || void 0;
        return new _CredentialsClient({ baseUrl, token, decryptionKey });
      }
      /** Returns true when a local-mode `sf_kek_...` decryption key is configured. */
      get isLocalMode() {
        return Boolean(this.decryptionKey);
      }
      /** Clears cached unwrapped vault keys from process memory. */
      clearCache() {
        this.cachedVaultKeys = null;
      }
      ensureVaultKeys(bundle) {
        if (this.cachedVaultKeys)
          return this.cachedVaultKeys;
        if (!this.decryptionKey) {
          throw new errors_js_1.AuthenticationError("This operation received local-mode ciphertext, but no decryptionKey (CREDENTIALS_KEY / sf_kek_...) was provided.");
        }
        if (!bundle) {
          throw new errors_js_1.DecryptionError("Server response did not include local key wrap material (`keys`).");
        }
        this.cachedVaultKeys = (0, crypto_js_1.unwrapVaultKeys)(this.decryptionKey, bundle);
        return this.cachedVaultKeys;
      }
      async request(method, path, body) {
        const url = `${this.apiRoot}${path}`;
        let attempt = 0;
        while (true) {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), this.timeoutMs);
          try {
            const headers = {
              Authorization: `Bearer ${this.token}`,
              Accept: "application/json"
            };
            const init = {
              method,
              headers,
              signal: controller.signal
            };
            if (body !== void 0) {
              headers["Content-Type"] = "application/json";
              init.body = JSON.stringify(body);
            }
            const res = await this.fetchFn(url, init);
            const text = await res.text();
            let parsed = null;
            if (text) {
              try {
                parsed = JSON.parse(text);
              } catch {
                parsed = { error: text };
              }
            }
            if (res.ok) {
              return parsed;
            }
            const message = parsed?.error || parsed?.message || `HTTP ${res.status}`;
            if ((res.status === 429 || res.status >= 500) && attempt < this.maxRetries) {
              const retryAfter = Number(res.headers.get("retry-after") || "0");
              const waitMs = retryAfter > 0 ? Math.min(retryAfter * 1e3, 1e4) : 500 * (attempt + 1);
              attempt++;
              await sleep(waitMs);
              continue;
            }
            switch (res.status) {
              case 400:
                throw new errors_js_1.ValidationError(message);
              case 401:
                throw new errors_js_1.AuthenticationError(message);
              case 403:
                throw new errors_js_1.ForbiddenError(message);
              case 404:
                throw new errors_js_1.NotFoundError(message);
              case 422:
                throw new errors_js_1.DecryptionError(message);
              case 429: {
                const retryAfter = Number(res.headers.get("retry-after") || "0") || void 0;
                throw new errors_js_1.RateLimitError(message, retryAfter);
              }
              default:
                throw new errors_js_1.CredentialsError(message, res.status);
            }
          } catch (err) {
            if (err instanceof errors_js_1.CredentialsError)
              throw err;
            if (err instanceof Error && err.name === "AbortError") {
              throw new errors_js_1.CredentialsError(`Request timed out after ${this.timeoutMs}ms`, 0, "TIMEOUT");
            }
            throw new errors_js_1.CredentialsError(`Network error calling ${method} ${path}: ${err instanceof Error ? err.message : String(err)}`, 0, "NETWORK_ERROR");
          } finally {
            clearTimeout(timer);
          }
        }
      }
      normalizeRawItem(raw, keysBundle, decrypt) {
        const base = {
          id: raw.id,
          folderId: raw.folderId ?? null,
          collectionId: raw.collectionId ?? null,
          isFavorite: Boolean(raw.isFavorite),
          createdAt: raw.createdAt,
          updatedAt: raw.updatedAt,
          isLimitDisabled: raw.isLimitDisabled,
          data: raw.data ?? null
        };
        if (raw.encryptedData !== void 0) {
          base.encryptedData = raw.encryptedData;
          base.iv = raw.iv;
          base.encryptedAccountKey = raw.encryptedAccountKey ?? null;
          if (decrypt && raw.iv && (this.decryptionKey || this.cachedVaultKeys)) {
            try {
              const vault = this.ensureVaultKeys(raw.keys ?? keysBundle);
              base.data = (0, crypto_js_1.decryptItemPayload)(raw.encryptedData, raw.iv, raw.encryptedAccountKey, vault);
            } catch {
              base.data = null;
            }
          }
        }
        return base;
      }
      /** Lists items (optionally paginated with `limit` and `cursor`). */
      async listItems(options = {}) {
        const params = new URLSearchParams();
        if (options.limit !== void 0)
          params.set("limit", String(options.limit));
        if (options.cursor)
          params.set("cursor", options.cursor);
        const qs = params.toString();
        const res = await this.request("GET", `/items${qs ? `?${qs}` : ""}`);
        const decrypt = options.decrypt ?? true;
        if (res.keys && decrypt && this.decryptionKey && !this.cachedVaultKeys) {
          this.cachedVaultKeys = (0, crypto_js_1.unwrapVaultKeys)(this.decryptionKey, res.keys);
        }
        return {
          items: res.items.map((row) => this.normalizeRawItem(row, res.keys, decrypt)),
          ...res.nextCursor !== void 0 ? { nextCursor: res.nextCursor } : {},
          ...res.keys ? { keys: res.keys } : {}
        };
      }
      /** Iterates all cursor pages and returns every accessible item. */
      async listAllItems(pageSize = 200, decrypt = true) {
        const all = [];
        let cursor = void 0;
        do {
          const page = await this.listItems({ limit: pageSize, cursor, decrypt });
          all.push(...page.items);
          cursor = page.nextCursor;
        } while (cursor);
        return all;
      }
      /** Gets a single item by UUID. */
      async getItem(id, decrypt = true) {
        const res = await this.request("GET", `/items/${encodeURIComponent(id)}`);
        return this.normalizeRawItem(res, res.keys, decrypt);
      }
      /**
       * Reads an item's password (server mode) or decrypts the full item payload and
       * returns `{ password, data, item }` (local mode).
       */
      async getItemPassword(id) {
        const res = await this.request("GET", `/items/${encodeURIComponent(id)}/password`);
        if (res.encryptedData && res.iv) {
          const vault = this.ensureVaultKeys(res.keys);
          const data = (0, crypto_js_1.decryptItemPayload)(res.encryptedData, res.iv, res.encryptedAccountKey, vault);
          const item = this.normalizeRawItem(res, res.keys, false);
          item.data = data;
          return {
            password: typeof data.password === "string" ? data.password : null,
            data,
            item
          };
        }
        return { password: typeof res.password === "string" ? res.password : null };
      }
      /** Finds decrypted items matching a title, URL, or username substring (case-insensitive). */
      async findItems(query) {
        const needle = query.trim().toLowerCase();
        const items = await this.listAllItems(200, true);
        if (!needle)
          return items;
        return items.filter((item) => {
          const title = String(item.data?.title ?? "").toLowerCase();
          const url = String(item.data?.url ?? "").toLowerCase();
          const username = String(item.data?.username ?? "").toLowerCase();
          return title.includes(needle) || url.includes(needle) || username.includes(needle);
        });
      }
      /** Resolves an item by UUID or exact title (falling back to unique case-insensitive match). */
      async resolveItem(idOrTitle) {
        if (UUID_REGEX.test(idOrTitle)) {
          return this.getItem(idOrTitle, true);
        }
        const items = await this.listAllItems(200, true);
        const exact = items.filter((i) => i.data?.title === idOrTitle);
        if (exact.length === 1)
          return exact[0];
        if (exact.length > 1) {
          throw new errors_js_1.ValidationError(`Multiple items share the exact title "${idOrTitle}". Specify the item UUID instead.`);
        }
        const ci = items.filter((i) => String(i.data?.title ?? "").toLowerCase() === idOrTitle.toLowerCase());
        if (ci.length === 1)
          return ci[0];
        if (ci.length > 1) {
          throw new errors_js_1.ValidationError(`Multiple items match "${idOrTitle}". Specify the item UUID instead.`);
        }
        throw new errors_js_1.NotFoundError(`No item found with id or title "${idOrTitle}".`);
      }
      /** Creates a new item in the token owner's personal vault. */
      async createItem(input) {
        if (!input.title || !input.title.trim()) {
          throw new errors_js_1.ValidationError("title is required.");
        }
        if (this.decryptionKey) {
          if (!this.cachedVaultKeys) {
            const listed = await this.listItems({ limit: 1, decrypt: false });
            if (listed.keys) {
              this.cachedVaultKeys = (0, crypto_js_1.unwrapVaultKeys)(this.decryptionKey, listed.keys);
            } else {
              throw new errors_js_1.AuthenticationError("Cannot encrypt a new local-mode item without account keys (requires read:account + read:password to fetch wrapped keys).");
            }
          }
          const { isFavorite, folderId, ...fields } = input;
          const payload = { type: "login", ...fields };
          const sealed = (0, crypto_js_1.encryptNewItemPayload)(payload, this.cachedVaultKeys);
          const created2 = await this.request("POST", "/items", {
            ...sealed,
            ...isFavorite !== void 0 ? { isFavorite } : {},
            ...folderId !== void 0 ? { folderId } : {}
          });
          return { ...this.normalizeRawItem(created2, void 0, false), data: payload };
        }
        const created = await this.request("POST", "/items", input);
        return this.normalizeRawItem(created, void 0, false);
      }
      /** Replaces an item's password, preserving all other fields in local mode. */
      async updateItemPassword(id, newPassword) {
        if (typeof newPassword !== "string") {
          throw new errors_js_1.ValidationError("newPassword must be a string.");
        }
        if (this.decryptionKey) {
          const current = await this.request("GET", `/items/${encodeURIComponent(id)}/password`);
          if (!current.encryptedData || !current.iv) {
            throw new errors_js_1.DecryptionError("Expected local-mode encryptedData/iv from GET /items/:id/password.");
          }
          const vault = this.ensureVaultKeys(current.keys);
          const existingData = (0, crypto_js_1.decryptItemPayload)(current.encryptedData, current.iv, current.encryptedAccountKey, vault);
          const merged = { ...existingData, password: newPassword };
          const sealed = (0, crypto_js_1.encryptExistingItemPayload)(merged, current.encryptedAccountKey, vault);
          const updated2 = await this.request("PUT", `/items/${encodeURIComponent(id)}/password`, sealed);
          return { ...this.normalizeRawItem(updated2, void 0, false), data: merged };
        }
        const updated = await this.request("PUT", `/items/${encodeURIComponent(id)}/password`, {
          password: newPassword
        });
        return this.normalizeRawItem(updated, void 0, false);
      }
      /** Partially updates item metadata and/or payload fields. */
      async updateItem(id, patch) {
        if (this.decryptionKey) {
          const metadataOnly = {};
          const fieldPatch = {};
          for (const [key, value] of Object.entries(patch)) {
            if (value === void 0)
              continue;
            if (METADATA_PATCH_KEYS.has(key))
              metadataOnly[key] = value;
            else
              fieldPatch[key] = value;
          }
          if (Object.keys(fieldPatch).length === 0) {
            const updated3 = await this.request("PATCH", `/items/${encodeURIComponent(id)}`, metadataOnly);
            return this.normalizeRawItem(updated3, void 0, false);
          }
          const current = await this.request("GET", `/items/${encodeURIComponent(id)}/password`);
          if (!current.encryptedData || !current.iv) {
            throw new errors_js_1.DecryptionError("Expected local-mode encryptedData/iv before patching.");
          }
          const vault = this.ensureVaultKeys(current.keys);
          const existingData = (0, crypto_js_1.decryptItemPayload)(current.encryptedData, current.iv, current.encryptedAccountKey, vault);
          const merged = { ...existingData, ...fieldPatch };
          const sealed = (0, crypto_js_1.encryptExistingItemPayload)(merged, current.encryptedAccountKey, vault);
          const updated2 = await this.request("PATCH", `/items/${encodeURIComponent(id)}`, {
            ...metadataOnly,
            ...sealed
          });
          return { ...this.normalizeRawItem(updated2, void 0, false), data: merged };
        }
        const updated = await this.request("PATCH", `/items/${encodeURIComponent(id)}`, patch);
        return this.normalizeRawItem(updated, void 0, false);
      }
      /** Soft-deletes an item (moves to trash). */
      async deleteItem(id) {
        return this.request("DELETE", `/items/${encodeURIComponent(id)}`);
      }
      /** Generates one or more passwords or passphrases via POST /api/v1/generate. */
      async generate(options = { type: "password" }) {
        const body = options.type ? options : { type: "password", ...options };
        return this.request("POST", "/generate", body);
      }
    };
    exports2.CredentialsClient = CredentialsClient2;
  }
});

// ../sdks/javascript/src/types.js
var require_types = __commonJS({
  "../sdks/javascript/src/types.js"(exports2) {
    "use strict";
    Object.defineProperty(exports2, "__esModule", { value: true });
  }
});

// src/cli.ts
var cli_exports = {};
__export(cli_exports, {
  runCli: () => runCli
});
module.exports = __toCommonJS(cli_exports);
var import_node_child_process = require("node:child_process");

// ../sdks/javascript/src/index.ts
var src_exports = {};
__export(src_exports, {
  CredentialsClient: () => import_client.CredentialsClient
});
var import_client = __toESM(require_client());
__reExport(src_exports, __toESM(require_crypto()));
__reExport(src_exports, __toESM(require_errors()));
__reExport(src_exports, __toESM(require_types()));

// src/cli.ts
var VERSION = "1.0.0";
function sanitizeEnvKey(name) {
  return name.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "SECRET";
}
function escapeDotenv(val) {
  if (/[\s"'`$\\#]/.test(val) || val.includes("\n")) {
    return JSON.stringify(val);
  }
  return val;
}
function escapePosixSingle(val) {
  return `'${val.replace(/'/g, `'\\''`)}'`;
}
function escapePowerShellSingle(val) {
  return `'${val.replace(/'/g, "''")}'`;
}
function printHelp(io) {
  io.stdout(`credentials v${VERSION} \u2014 Zero-knowledge vault CLI

Usage:
  credentials <command> [options]

Commands:
  doctor                        Verify URL, token format, and API connectivity
  list                          List accessible vault items
  get <id-or-title>             Fetch an item or specific field (password, username, url, totp, notes)
  create                        Create a new vault item
  update <id-or-title>          Update fields on an existing vault item
  rotate <id-or-title>          Generate (or set) a new password on an existing item
  delete <id-or-title>          Move an item to trash
  generate                      Generate passwords or passphrases via /api/v1/generate
  export                        Export secrets as env, sh, powershell, cmd, json, k8s-secret, or docker-env
  run -- <cmd...>               Inject vault secrets into child process env without disk files

Global Options:
  --url <url>                   Vault URL (default: $CREDENTIALS_URL or $CREDENTIALS_BASE_URL)
  --token <sf_pat_...>          Personal access token (default: $CREDENTIALS_TOKEN)
  --key <sf_kek_...>            Local decryption key (default: $CREDENTIALS_KEY; never sent)
  --json                        Emit JSON output
  -h, --help                    Show help
  -v, --version                 Show version
`);
}
function parseArgv(argv) {
  const dashDash = argv.indexOf("--");
  const mainArgs = dashDash >= 0 ? argv.slice(0, dashDash) : argv;
  const passthrough = dashDash >= 0 ? argv.slice(dashDash + 1) : [];
  const positional = [];
  const flags = {};
  for (let i = 0; i < mainArgs.length; i++) {
    const arg = mainArgs[i];
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
      continue;
    }
    if (arg === "-v" || arg === "--version") {
      flags.version = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      let key;
      let val;
      if (eq >= 0) {
        key = arg.slice(2, eq);
        val = arg.slice(eq + 1);
      } else {
        key = arg.slice(2);
        const next = mainArgs[i + 1];
        if (next !== void 0 && !next.startsWith("-")) {
          val = next;
          i++;
        } else {
          val = true;
        }
      }
      const existing = flags[key];
      if (existing === void 0) {
        flags[key] = val;
      } else if (Array.isArray(existing)) {
        existing.push(String(val));
      } else {
        flags[key] = [String(existing), String(val)];
      }
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags, passthrough };
}
function strFlag(flags, key) {
  const v = flags[key];
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v[v.length - 1];
  return void 0;
}
function listFlag(flags, key) {
  const v = flags[key];
  if (typeof v === "string") return [v];
  if (Array.isArray(v)) return v;
  return [];
}
function boolFlag(flags, key) {
  const v = flags[key];
  return v === true || v === "true" || v === "1";
}
function createClient(flags, env) {
  const baseUrl = strFlag(flags, "url") || env.CREDENTIALS_URL || env.CREDENTIALS_BASE_URL || "";
  const token = strFlag(flags, "token") || env.CREDENTIALS_TOKEN || "";
  const decryptionKey = strFlag(flags, "key") || env.CREDENTIALS_KEY || void 0;
  return new import_client.CredentialsClient({ baseUrl, token, decryptionKey });
}
function getField(item, field) {
  if (field === "id") return item.id;
  const val = item.data?.[field];
  if (val === void 0 || val === null) return "";
  if (typeof val === "string") return val;
  return JSON.stringify(val);
}
async function runCli(argv, io = {
  stdout: (s) => process.stdout.write(s + "\n"),
  stderr: (s) => process.stderr.write(s + "\n"),
  env: process.env
}) {
  const { positional, flags, passthrough } = parseArgv(argv);
  if (flags.version) {
    io.stdout(`credentials ${VERSION}`);
    return 0;
  }
  if (flags.help || positional.length === 0) {
    printHelp(io);
    return 0;
  }
  const command = positional[0];
  const jsonOut = boolFlag(flags, "json");
  try {
    const client = createClient(flags, io.env);
    switch (command) {
      case "doctor": {
        const res = await client.listItems({ limit: 1, decrypt: client.isLocalMode });
        const summary = {
          ok: true,
          apiRoot: client.apiRoot,
          mode: client.isLocalMode ? "local" : "server",
          sampleItemsVisible: res.items.length,
          localKeysPresent: Boolean(res.keys) || client.isLocalMode
        };
        if (jsonOut) {
          io.stdout(JSON.stringify(summary, null, 2));
        } else {
          io.stdout(`OK: connected to ${summary.apiRoot} (mode=${summary.mode}, visibleSample=${summary.sampleItemsVisible})`);
        }
        return 0;
      }
      case "list": {
        const limitStr = strFlag(flags, "limit");
        const search = strFlag(flags, "search");
        let items;
        if (search) {
          items = await client.findItems(search);
        } else if (limitStr) {
          const page = await client.listItems({ limit: Number(limitStr) });
          items = page.items;
        } else {
          items = await client.listAllItems();
        }
        if (jsonOut) {
          io.stdout(JSON.stringify({ items }, null, 2));
        } else {
          for (const item of items) {
            const title = item.data?.title || "(encrypted / untitled)";
            const user = item.data?.username ? ` (${item.data.username})` : "";
            io.stdout(`${item.id}	${title}${user}`);
          }
        }
        return 0;
      }
      case "get": {
        const target = positional[1];
        if (!target) {
          io.stderr("Usage: credentials get <id-or-title> [--field password|username|url|totp|notes|all]");
          return 2;
        }
        const field = strFlag(flags, "field") || "all";
        const item = await client.resolveItem(target);
        let password = typeof item.data?.password === "string" ? item.data.password : void 0;
        if ((field === "password" || field === "all") && password === void 0) {
          const pw = await client.getItemPassword(item.id);
          if (pw.data) item.data = pw.data;
          if (pw.password !== null) password = pw.password;
        }
        if (field !== "all") {
          const val = field === "password" ? password ?? "" : getField(item, field);
          if (jsonOut) {
            io.stdout(JSON.stringify({ id: item.id, field, value: val }, null, 2));
          } else {
            io.stdout(val);
          }
          return 0;
        }
        if (jsonOut || !boolFlag(flags, "raw")) {
          io.stdout(JSON.stringify(item, null, 2));
        } else {
          io.stdout(JSON.stringify(item.data ?? {}));
        }
        return 0;
      }
      case "create": {
        const title = strFlag(flags, "title");
        if (!title) {
          io.stderr("Usage: credentials create --title <TITLE> [--username ...] [--password ...|--generate]");
          return 2;
        }
        let password = strFlag(flags, "password");
        if (boolFlag(flags, "generate") && !password) {
          const gen = await client.generate({
            type: "password",
            preset: strFlag(flags, "preset") || "strong",
            options: strFlag(flags, "length") ? { length: Number(strFlag(flags, "length")) } : void 0
          });
          password = gen.results[0].value;
        }
        const tagsRaw = strFlag(flags, "tags");
        const created = await client.createItem({
          type: strFlag(flags, "type") || "login",
          title,
          username: strFlag(flags, "username"),
          password,
          url: strFlag(flags, "url"),
          notes: strFlag(flags, "notes"),
          totp: strFlag(flags, "totp"),
          tags: tagsRaw ? tagsRaw.split(",").map((t) => t.trim()).filter(Boolean) : void 0,
          isFavorite: flags.favorite !== void 0 ? boolFlag(flags, "favorite") : void 0
        });
        if (jsonOut) {
          io.stdout(JSON.stringify(created, null, 2));
        } else {
          io.stdout(`Created ${created.id} (${title})`);
        }
        return 0;
      }
      case "update": {
        const target = positional[1];
        if (!target) {
          io.stderr("Usage: credentials update <id-or-title> [--title ...] [--username ...] [--password ...]");
          return 2;
        }
        const item = await client.resolveItem(target);
        const patch = {};
        for (const key of ["title", "username", "password", "url", "notes", "totp"]) {
          const val = strFlag(flags, key);
          if (val !== void 0) patch[key] = val;
        }
        if (flags.favorite !== void 0) patch.isFavorite = boolFlag(flags, "favorite");
        const updated = await client.updateItem(item.id, patch);
        if (jsonOut) {
          io.stdout(JSON.stringify(updated, null, 2));
        } else {
          io.stdout(`Updated ${updated.id}`);
        }
        return 0;
      }
      case "rotate": {
        const target = positional[1];
        if (!target) {
          io.stderr("Usage: credentials rotate <id-or-title> [--password ...] [--length N] [--preset strong]");
          return 2;
        }
        const item = await client.resolveItem(target);
        let nextPassword = strFlag(flags, "password");
        if (!nextPassword) {
          const gen = await client.generate({
            type: "password",
            preset: strFlag(flags, "preset") || "strong",
            options: strFlag(flags, "length") ? { length: Number(strFlag(flags, "length")) } : void 0
          });
          nextPassword = gen.results[0].value;
        }
        const updated = await client.updateItemPassword(item.id, nextPassword);
        if (jsonOut) {
          io.stdout(JSON.stringify({ id: updated.id, rotated: true, updatedAt: updated.updatedAt }, null, 2));
        } else {
          io.stdout(`Rotated password for ${updated.id}`);
        }
        return 0;
      }
      case "delete": {
        const target = positional[1];
        if (!target) {
          io.stderr("Usage: credentials delete <id-or-title>");
          return 2;
        }
        const item = await client.resolveItem(target);
        const res = await client.deleteItem(item.id);
        if (jsonOut) {
          io.stdout(JSON.stringify(res, null, 2));
        } else {
          io.stdout(`Moved ${res.id} to trash`);
        }
        return 0;
      }
      case "generate": {
        const type = strFlag(flags, "type") === "passphrase" ? "passphrase" : "password";
        const count = strFlag(flags, "count") ? Number(strFlag(flags, "count")) : 1;
        const result = type === "passphrase" ? await client.generate({
          type: "passphrase",
          count,
          options: {
            words: strFlag(flags, "words") ? Number(strFlag(flags, "words")) : void 0,
            separator: strFlag(flags, "separator"),
            capitalize: flags.capitalize !== void 0 ? boolFlag(flags, "capitalize") : void 0,
            includeNumber: flags["include-number"] !== void 0 ? boolFlag(flags, "include-number") : void 0
          }
        }) : await client.generate({
          type: "password",
          preset: strFlag(flags, "preset"),
          count,
          options: strFlag(flags, "length") ? { length: Number(strFlag(flags, "length")) } : void 0
        });
        if (jsonOut) {
          io.stdout(JSON.stringify(result, null, 2));
        } else {
          for (const entry of result.results) {
            io.stdout(entry.value);
          }
        }
        return 0;
      }
      case "export": {
        const format = strFlag(flags, "format") || "env";
        const prefix = strFlag(flags, "prefix") || "";
        const search = strFlag(flags, "search");
        const items = search ? await client.findItems(search) : await client.listAllItems();
        const kv = {};
        for (const item of items) {
          const title = item.data?.title;
          if (!title) continue;
          const base = `${prefix}${sanitizeEnvKey(title)}`;
          let password = typeof item.data?.password === "string" ? item.data.password : void 0;
          if (password === void 0) {
            try {
              const pw = await client.getItemPassword(item.id);
              if (pw.password !== null) password = pw.password;
            } catch {
            }
          }
          if (item.data?.username) kv[`${base}_USERNAME`] = String(item.data.username);
          if (password !== void 0) kv[`${base}_PASSWORD`] = password;
          if (item.data?.url) kv[`${base}_URL`] = String(item.data.url);
        }
        if (format === "json") {
          io.stdout(JSON.stringify(kv, null, 2));
        } else if (format === "k8s-secret") {
          const name = strFlag(flags, "name") || "credentials-secrets";
          const namespace = strFlag(flags, "namespace") || "default";
          io.stdout(
            JSON.stringify(
              {
                apiVersion: "v1",
                kind: "Secret",
                metadata: { name, namespace },
                type: "Opaque",
                stringData: kv
              },
              null,
              2
            )
          );
        } else if (format === "docker-env") {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`${k}=${v.replace(/\r?\n/g, "\\n")}`);
          }
        } else if (format === "sh") {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`export ${k}=${escapePosixSingle(v)}`);
          }
        } else if (format === "powershell") {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`$env:${k} = ${escapePowerShellSingle(v)}`);
          }
        } else if (format === "cmd") {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`set "${k}=${v.replace(/[\r\n]/g, "")}"`);
          }
        } else {
          for (const [k, v] of Object.entries(kv)) {
            io.stdout(`${k}=${escapeDotenv(v)}`);
          }
        }
        return 0;
      }
      case "run": {
        if (passthrough.length === 0) {
          io.stderr("Usage: credentials run [--map ENV_VAR=ItemTitle:field] [--prefix CRED_] -- <command...>");
          return 2;
        }
        const maps = listFlag(flags, "map");
        const prefix = strFlag(flags, "prefix") || "";
        const injected = {};
        if (maps.length > 0) {
          for (const spec of maps) {
            const eq = spec.indexOf("=");
            if (eq <= 0) {
              io.stderr(`Invalid --map specification "${spec}". Expected ENV_VAR=ItemTitle[:field].`);
              return 2;
            }
            const envName = spec.slice(0, eq);
            const targetSpec = spec.slice(eq + 1);
            const colon = targetSpec.lastIndexOf(":");
            const itemRef = colon > 0 ? targetSpec.slice(0, colon) : targetSpec;
            const field = colon > 0 ? targetSpec.slice(colon + 1) : "password";
            const item = await client.resolveItem(itemRef);
            if (field === "password" && typeof item.data?.password !== "string") {
              const pw = await client.getItemPassword(item.id);
              injected[envName] = pw.password ?? "";
            } else {
              injected[envName] = getField(item, field);
            }
          }
        } else {
          const items = await client.listAllItems();
          for (const item of items) {
            const title = item.data?.title;
            if (!title) continue;
            const base = `${prefix}${sanitizeEnvKey(title)}`;
            if (typeof item.data?.password === "string") {
              injected[`${base}_PASSWORD`] = item.data.password;
            }
            if (typeof item.data?.username === "string") {
              injected[`${base}_USERNAME`] = item.data.username;
            }
          }
        }
        const [cmd, ...cmdArgs] = passthrough;
        const mergedEnv = { ...io.env, ...injected };
        let child = (0, import_node_child_process.spawnSync)(cmd, cmdArgs, {
          stdio: "inherit",
          env: mergedEnv
        });
        if (child.error && process.platform === "win32") {
          child = (0, import_node_child_process.spawnSync)(cmd, cmdArgs, {
            stdio: "inherit",
            env: mergedEnv,
            shell: true
          });
        }
        if (child.error) {
          io.stderr(`Failed to execute "${cmd}": ${child.error.message}`);
          return 1;
        }
        return child.status ?? 1;
      }
      default:
        io.stderr(`Unknown command: ${command}`);
        printHelp(io);
        return 2;
    }
  } catch (err) {
    if (err instanceof src_exports.CredentialsError) {
      if (jsonOut) {
        io.stderr(JSON.stringify({ ok: false, code: err.code, statusCode: err.statusCode, error: err.message }));
      } else {
        io.stderr(`Error (${err.code}): ${err.message}`);
      }
      return 1;
    }
    io.stderr(`Unexpected error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  runCli
});
