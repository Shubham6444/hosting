const mysql = require("mysql2/promise");

// ─── Single source of truth for connection config ──────────────────────────────
const DB_CONFIG = {
  host: process.env.MYSQL_HOST || "localhost", // Docker service name
  user: process.env.MYSQL_ROOT_USER || "root",
  password: process.env.MYSQL_ROOT_PASSWORD || "SuperSecret123",
  connectTimeout: 10000,
};

async function createMysqlUser(username, password) {
  const connection = await mysql.createConnection(DB_CONFIG);

  try {
    const dbName = `db_${username}`;

    await connection.query(`CREATE DATABASE \`${dbName}\``);
    await connection.query(
      `CREATE USER '${username}'@'%' IDENTIFIED BY '${password}'`,
    );
    await connection.query(
      `GRANT ALL PRIVILEGES ON \`${dbName}\`.* TO '${username}'@'%'`,
    );
    await connection.query(`FLUSH PRIVILEGES`);

    return {
      dbName,
      username,
      password,
      url: `mysql://${username}:${password}@${DB_CONFIG.host}:8082/${dbName}`,
    };
  } finally {
    await connection.end();
  }
}

async function deleteMysqlUser(username, dbName) {
  const connection = await mysql.createConnection(DB_CONFIG);

  try {
    await connection.query(`DROP DATABASE IF EXISTS \`${dbName}\``);
    await connection.query(`DROP USER IF EXISTS '${username}'@'%'`);
    await connection.query(`FLUSH PRIVILEGES`);
  } finally {
    await connection.end();
  }
}

module.exports = { createMysqlUser, deleteMysqlUser };
