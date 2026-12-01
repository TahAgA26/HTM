
const fs = require("node:fs/promises");
const path = require("node:path");

const DATA_DIR = path.join(__dirname, "../data");

const FILES = {
  users: "users.json",
  admins: "admins.json",
  audit: "audit.json"
};

const queues = new Map();

async function initializeStorage() {
  await fs.mkdir(DATA_DIR, { recursive: true });

  for (const filename of Object.values(FILES)) {
    const filePath = path.join(DATA_DIR, filename);

    try {
      await fs.access(filePath);
    } catch {
      await fs.writeFile(
        filePath,
        JSON.stringify([], null, 2),
        "utf8"
      );
    }
  }

  console.log("[HTM] Storage initialized");
}

async function readData(name) {
  const filename = FILES[name];

  if (!filename) {
    throw new Error("Unknown storage collection");
  }

  const filePath = path.join(DATA_DIR, filename);

  try {
    const content = await fs.readFile(filePath, "utf8");
    const data = JSON.parse(content);

    if (!Array.isArray(data)) {
      throw new Error("Invalid storage format");
    }

    return data;
  } catch (error) {
    if (error.code === "ENOENT") {
      return [];
    }

    throw new Error(
      `Cannot read ${filename}: ${error.message}`
    );
  }
}

async function writeData(name, data) {
  const filename = FILES[name];

  if (!filename) {
    throw new Error("Unknown storage collection");
  }

  if (!Array.isArray(data)) {
    throw new Error("Storage data must be an array");
  }

  const previous = queues.get(name) || Promise.resolve();

  const operation = previous.then(async () => {
    await initializeStorage();

    const filePath = path.join(DATA_DIR, filename);
    const tempPath = filePath + ".tmp";

    await fs.writeFile(
      tempPath,
      JSON.stringify(data, null, 2),
      "utf8"
    );

    await fs.rename(tempPath, filePath);
  });

  queues.set(
    name,
    operation.catch(() => {})
  );

  return operation;
}

async function addItem(name, item) {
  const data = await readData(name);

  data.push(item);

  await writeData(name, data);

  return item;
}

async function updateItem(name, id, updates) {
  const data = await readData(name);

  const index = data.findIndex(
    item => item.id === id
  );

  if (index === -1) {
    return null;
  }

  data[index] = {
    ...data[index],
    ...updates
  };

  await writeData(name, data);

  return data[index];
}

async function removeItem(name, id) {
  const data = await readData(name);

  const filtered = data.filter(
    item => item.id !== id
  );

  if (filtered.length === data.length) {
    return false;
  }

  await writeData(name, filtered);

  return true;
}

module.exports = {
  initializeStorage,
  readData,
  writeData,
  addItem,
  updateItem,
  removeItem
};
  
