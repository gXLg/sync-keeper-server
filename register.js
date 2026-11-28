const { BadTable } = require("badb");
const UUID_REGEX = /^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$/;

(async () => {
  const uuid = process.argv[2];
  if (!UUID_REGEX.test(uuid)) {
    console.log("Wrong format of argument!");
    return;
  }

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

  await locks[uuid]((l, c) => {
    // create or unlock
    l.lastSyncTimestamp = "0";
    l.ownerId = "";
    l.ownerUsername = "";
    l.lockId = "";
    c.confirm();
  });

})();
