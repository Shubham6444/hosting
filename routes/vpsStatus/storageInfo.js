const fs = require("fs");
const path = require("path");
const { exec } = require("child_process");

async function getFolderSize(folderPath) {
  let totalSize = 0;

  let files;
  try {
    files = await fs.promises.readdir(folderPath);
  } catch (err) {
    if (err.code === "EACCES") {
      console.warn("Skip folder (no permission):", folderPath);
      return 0;
    }
    throw err;
  }

  for (const file of files) {
    const filePath = path.join(folderPath, file);

    try {
      const stats = await fs.promises.stat(filePath);

      if (stats.isDirectory()) {
        totalSize += await getFolderSize(filePath);
      } else {
        totalSize += stats.size;
      }
    } catch (err) {
      if (err.code === "EACCES") {
        console.warn("Skip file:", filePath);
        continue;
      }
      throw err;
    }
  }

  return totalSize;
}

function getContainerSize(containerName) {
  return new Promise((resolve, reject) => {
    exec(
      `docker exec ${containerName} du -sh / 2>/dev/null || true`,
      (error, stdout) => {
        if (!stdout) return reject("No output");

        // example: "533M\t/"
        const match = stdout.trim().match(/^([\d.]+)([KMGTP]?)/i);
        if (!match) return reject("Parse error");

        const value = parseFloat(match[1]);
        const unit = match[2].toUpperCase();

        let bytes = value;

        switch (unit) {
          case "K":
            bytes *= 1024;
            break;
          case "M":
            bytes *= 1024 ** 2;
            break;
          case "G":
            bytes *= 1024 ** 3;
            break;
          case "T":
            bytes *= 1024 ** 4;
            break;
          case "P":
            bytes *= 1024 ** 5;
            break;
          default:
            // bytes already
            break;
        }

        resolve(Math.round(bytes)); // ✅ bytes return
      },
    );
  });
}

function formatSize(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 ** 2) return (bytes / 1024).toFixed(2) + " KB";
  if (bytes < 1024 ** 3) return (bytes / 1024 ** 2).toFixed(2) + " MB";
  return (bytes / 1024 ** 3).toFixed(2) + " GB";
}

module.exports = { getFolderSize, formatSize, getContainerSize };
// // usage
// (async () => {
//   const folderPath = "/home/skm/lab/host/hosting/vpsdata";

//   const size = await getFolderSize(folderPath);
//   console.log("Total Size:", formatSize(size));
// })();
