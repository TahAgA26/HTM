const fs = require("node:fs/promises");
const path = require("node:path");
const crypto = require("node:crypto");

const DATA_DIR = path.join(__dirname, "../data");

const FILES = Object.freeze({
  users: "users.json",
  admins: "admins.json",
  audit: "audit.json"
});

const queues = new Map();

function getFilePath(name) {
  const filename = FILES[name];

  if (!filename) {
    throw new Error("UNKNOWN_STORAGE_COLLECTION");
  }

  return path.join(DATA_DIR, filename);
}

// ایجاد پوشه و فایل‌های موردنیاز
async function ensureCollection(name) {
  const filePath = getFilePath(name);

  await fs.mkdir(DATA_DIR, { recursive: true });

  try {
    const handle = await fs.open(filePath, "wx");
    try {
      await handle.writeFile("[]", "utf8");
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (error.code !== "EEXIST") {
      throw error;
    }
  }
}

async function initializeStorage() {
  await fs.mkdir(DATA_DIR, { recursive: true });

  for (const name of Object.keys(FILES)) {
    await ensureCollection(name);
  }

  console.log("[HTM] Storage initialized");
}

// قفل عملیات هر مجموعه برای جلوگیری از تداخل
async function withLock(name, callback) {
  getFilePath(name);

  const previous = queues.get(name) || Promise.resolve();
  const operation = previous
    .catch(() => {})
    .then(callback);

  queues.set(name, operation);

  try {
    return await operation;
  } finally {
    if (queues.get(name) === operation) {
      queues.delete(name);
    }
  }
}

// خواندن مستقیم اطلاعات
async function readFromDisk(name) {
  await ensureCollection(name);

  const filePath = getFilePath(name);
  const content = await fs.readFile(filePath, "utf8");

  let data;

  try {
    data = JSON.parse(content);
  } catch {
    throw new Error(`INVALID_JSON: ${FILES[name]}`);
  }

  if (!Array.isArray(data)) {
    throw new Error(`INVALID_STORAGE_FORMAT: ${FILES[name]}`);
  }

  return data;
}

// نوشتن امن با فایل موقت و جایگزینی اتمی
async function writeToDisk(name, data) {
  if (!Array.isArray(data)) {
    throw new Error("STORAGE_DATA_MUST_BE_ARRAY");
  }

  await ensureCollection(name);

  const filePath = getFilePath(name);
  const tempPath = `${filePath}.${process.pid}.${crypto.randomUUID()}.tmp`;

  try {
    await fs.writeFile(
      tempPath,
      JSON.stringify(data, null, 2),
      { encoding: "utf8", flag: "wx" }
    );

    await fs.rename(tempPath, filePath);
  } catch (error) {
    await fs.unlink(tempPath).catch(() => {});
    throw error;
  }
}

// خواندن اطلاعات
async function readData(name) {
  return withLock(name, () => readFromDisk(name));
}

// جایگزینی کامل اطلاعات
async function writeData(name, data) {
  return withLock(name, () => writeToDisk(name, data));
}

// افزودن آیتم
async function addItem(name, item) {
  return withLock(name, async () => {
    const data = await readFromDisk(name);

    data.push(item);

    await writeToDisk(name, data);

    return item;
  });
}

// ثبت کاربر با نام کاربری یکتا
async function addUserIfUsernameAvailable(user) {
  if (
    !user ||
    typeof user.username !== "string" ||
    !user.username.trim()
  ) {
    throw new Error("INVALID_USER");
  }

  const username = user.username.trim().toLowerCase();

  return withLock("users", async () => {
    const users = await readFromDisk("users");

    const exists = users.some(
      item =>
        typeof item.username === "string" &&
        item.username.trim().toLowerCase() === username
    );

    if (exists) {
      throw new Error("USERNAME_TAKEN");
    }

    users.push({
      ...user,
      username
    });

    await writeToDisk("users", users);

    return user;
  });
}

// به‌روزرسانی آیتم
async function updateItem(name, id, updates) {
  if (!updates || typeof updates !== "object" || Array.isArray(updates)) {
    throw new Error("INVALID_UPDATES");
  }

  return withLock(name, async () => {
    const data = await readFromDisk(name);

    const index = data.findIndex(item => item.id === id);

    if (index === -1) {
      return null;
    }

    data[index] = {
      ...data[index],
      ...updates,
      id: data[index].id
    };

    await writeToDisk(name, data);

    return data[index];
  });
}

// حذف آیتم
async function removeItem(name, id) {
  return withLock(name, async () => {
    const data = await readFromDisk(name);

    const filtered = data.filter(item => item.id !== id);

    if (filtered.length === data.length) {
      return false;
    }

    await writeToDisk(name, filtered);

    return true;
  });
}

module.exports = {
  initializeStorage,
  readData,
  writeData,
  addItem,
  addUserIfUsernameAvailable,
  updateItem,
  removeItem
};
