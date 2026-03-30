const { MongoClient } = require("mongodb");

async function createUserDb(username, password) {
  const rootUri = process.env.DATABASE_ADMIN;
  const client = new MongoClient(rootUri);

  try {
    await client.connect();

    const dbName = `db_${username}`;
    const db = client.db(dbName);

    // create user using db.command
    await db.command({
      createUser: username,
      pwd: password,
      roles: [{ role: "readWrite", db: dbName }],
    });

    return {
      url: `mongodb://${username}:${password}@server.nginxsoft.online/${dbName}`,
      dbName,
      username,
      password,
    };
  } finally {
    await client.close();
  }
}
module.exports = { createUserDb };

// test
// (async () => {
//   try {
//     const data = await createUserDb("user1", "pass123");
//     console.log(data);
//   } catch (err) {
//     console.error("Error:", err);
//   }
// })();
