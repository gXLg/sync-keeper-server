const fs = require("fs");
const crypto = require("node:crypto");
const zlib = require("node:zlib");

const express = require("express");
const { BadTable } = require("badb");

const { parseCustomJson } = require("./parser.js");

const PORT = parseInt(process.argv[2] ?? 8080);
const UUID_REGEX = /^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,10}$/;
const PROOF_REGEX = /^[0-9a-f]{128}$/;
const SYNC_TIMEOUT = 1000 * 60 * 60; // 1 hour
const BACKUP_TIMEOUT = 1000 * 60 * 60 * 24; // 24 hours

function checkProof(identity, proof, content) {
  const key = crypto.createPublicKey({ "key": Buffer.from(identity, "base64"), "type": "spki", "format": "der" });
  return crypto.verify(null, Buffer.from(content + ""), key, Buffer.from(proof + "", "hex"));
}

(async () => {

  const app = express();
  const locks = new BadTable("./saves/locks.badb", {
    "key": "uuid",
    "values": [
      { "name": "uuid", "maxLength": 36 },
      { "name": "ownerId", "maxLength": 60 },
      { "name": "ownerUsername", "maxLength": 10 },
      { "name": "lockId", "maxLength": 36 },
      { "name": "lastSyncTimestamp", "maxLength": 20 },
      { "name": "lastBackupTimestamp", "maxLength": 20 }
    ]
  });

  app.use(express.json({ "limit": "200mb" }));

  app.use((req, res, next) => {
    res.success = data => res.json({ "success": true, "data": data });
    res.failure = () => res.json({ "success": false, "data": null });
    req.timestamp = Date.now();
    next();
  });

  app.get("/:uuid/meta", async (req, res) => {
    const uuid = req.params.uuid;
    if (!UUID_REGEX.test(uuid)) return res.failure();
    const meta = await locks[uuid]((l, c) => {
      if (!c.exists()) return null;
      const info = parseCustomJson(fs.readFileSync(`./saves/${uuid}/info`, "utf8"));
      if (info == null) return null;
      const { name, guid } = info;
      const owner = (req.timestamp - l.lastSyncTimestamp > SYNC_TIMEOUT) ? null : l.ownerUsername;
      return { name, owner, "id": guid };
    });
    if (meta == null) return res.failure();
    console.log("META   |", uuid, "->", meta.name);
    res.success(meta);
  });

  app.post("/:uuid/lock", async (req, res) => {
    const uuid = req.params.uuid;
    if (!UUID_REGEX.test(uuid)) return res.failure();
    const { identity, username, proof } = req.body ?? {};
    if (!USERNAME_REGEX.test(username)) return res.failure();
    if (identity?.length != 60) return res.failure();
    try {
      if (!checkProof(identity, proof, identity + username)) return res.failure();
    } catch {
      return res.failure();
    }
    const data = await locks[uuid]((l, c) => {
      if (!c.exists()) return null;
      if (req.timestamp - l.lastSyncTimestamp < SYNC_TIMEOUT) return null;
      const lockId = crypto.randomUUID();
      l.ownerId = identity;
      l.ownerUsername = username;
      l.lockId = lockId;
      l.lastSyncTimestamp = req.timestamp.toString();
      const map = fs.readFileSync(`./saves/${uuid}/map`).toString("base64");
      const gen = fs.readFileSync(`./saves/${uuid}/gen`).toString("base64");
      const info = fs.readFileSync(`./saves/${uuid}/info`).toString("base64");
      const world = fs.readFileSync(`./saves/${uuid}/world`).toString("base64");
      if (req.timestamp - l.lastBackupTimestamp > BACKUP_TIMEOUT) {
        const datename = (new Date(req.timestamp)).toISOString().split(".")[0].replaceAll(/[^0-9]/g, "-");
        const backup = zlib.gzipSync(JSON.stringify({ map, gen, info, world }));
        fs.writeFileSync(`./saves/${uuid}/backup_${datename}.json.gz`, backup);
      }
      return { lockId, map, gen, info, world };
    });
    if (data == null) return res.failure();
    console.log("LOCK   |", uuid, "by", username);
    res.success(data);
  });

  app.post("/:uuid/sync", async (req, res) => {
    const uuid = req.params.uuid;
    if (!UUID_REGEX.test(uuid)) return res.failure();
    const { map, gen, info, world, proof } = req.body ?? {};
    if (!PROOF_REGEX.test(proof)) return res.failure();
    const data = await locks[uuid]((l, c) => {
      if (!c.exists()) return null;
      if (l.lockId == "") return null;
      if (!checkProof(l.ownerId, proof, map + gen + info + world)) return null;
      l.lastSyncTimestamp = req.timestamp.toString();
      fs.writeFileSync(`./saves/${uuid}/map`, Buffer.from(map, "base64"));
      fs.writeFileSync(`./saves/${uuid}/gen`, Buffer.from(gen, "base64"));
      fs.writeFileSync(`./saves/${uuid}/info`, Buffer.from(info, "base64"));
      fs.writeFileSync(`./saves/${uuid}/world`, Buffer.from(world, "base64"));
      return { "username": l.ownerUsername };
    });
    if (data == null) return res.failure();
    console.log("SYNC   |", uuid, "by", data.username);
    res.success();
  });

  app.post("/:uuid/unlock", async (req, res) => {
    const uuid = req.params.uuid;
    if (!UUID_REGEX.test(uuid)) return res.failure();
    const { proof } = req.body ?? {};
    if (!PROOF_REGEX.test(proof)) return res.failure();
    const data = await locks[uuid]((l, c) => {
      if (!c.exists()) return null;
      if (l.lockId == "") return null;
      if (!checkProof(l.ownerId, proof, l.lockId)) return null;
      l.lastSyncTimestamp = "0";
      l.ownerId = "";
      l.ownerUsername = "";
      l.lockId = "";
      return { };
    });
    if (data == null) return res.failure();
    console.log("UNLOCK |", uuid);
    res.success();
  });

  const server = app.listen(PORT, () => console.log("Server up!"));
  process.on("SIGINT", () => {
    console.log("\rCTRL+C pressed, stopping ... ");
    server.close();
  });

})();
