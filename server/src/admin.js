
const crypto = require("node:crypto");
const storage = require("./storage");

const OWNER_EMAIL = String(
  process.env.HTM_OWNER_EMAIL || ""
).trim().toLowerCase();

const PERMISSIONS = [
  "users.view",
  "users.freeze",
  "users.ban",
  "users.delete",
  "users.badge",
  "admins.manage"
];

async function getUsers() {
  return storage.readData("users");
}

async function findUser(id) {
  const users = await getUsers();
  return users.find(user => user.id === id) || null;
}

async function isOwner(actorId) {
  if (!OWNER_EMAIL) return false;

  const actor = await findUser(actorId);

  return Boolean(
    actor &&
    actor.email === OWNER_EMAIL &&
    actor.status === "ACTIVE"
  );
}

async function getAdmin(actorId) {
  const users = await getUsers();

  return users.find(
    user =>
      user.id === actorId &&
      user.role === "SUPER_ADMIN" &&
      user.status === "ACTIVE"
  ) || null;
}

async function hasPermission(actorId, permission) {
  if (await isOwner(actorId)) return true;

  const admin = await getAdmin(actorId);

  return Boolean(
    admin &&
    Array.isArray(admin.permissions) &&
    admin.permissions.includes(permission)
  );
}

async function requirePermission(actorId, permission) {
  if (!await hasPermission(actorId, permission)) {
    throw new Error("PERMISSION_DENIED");
  }
}

async function audit(actorId, action, targetId) {
  await storage.addItem("audit", {
    id: crypto.randomUUID(),
    actorId,
    action,
    targetId: targetId || null,
    createdAt: new Date().toISOString()
  });
}

async function assignAdmin(actorId, targetId, permissions = []) {
  if (!await isOwner(actorId)) {
    throw new Error("OWNER_ONLY");
  }

  if (!Array.isArray(permissions)) {
    throw new Error("INVALID_PERMISSIONS");
  }

  if (permissions.some(p => !PERMISSIONS.includes(p))) {
    throw new Error("INVALID_PERMISSIONS");
  }

  const target = await findUser(targetId);

  if (!target || target.status === "DELETED") {
    throw new Error("USER_NOT_FOUND");
  }

  if (target.role === "OWNER") {
    throw new Error("CANNOT_CHANGE_OWNER");
  }

  await storage.updateItem("users", targetId, {
    role: "SUPER_ADMIN",
    permissions: [...new Set(permissions)]
  });

  await audit(actorId, "ADMIN_ASSIGNED", targetId);
}

async function removeAdmin(actorId, targetId) {
  if (!await isOwner(actorId)) {
    throw new Error("OWNER_ONLY");
  }

  const target = await findUser(targetId);

  if (!target) {
    throw new Error("USER_NOT_FOUND");
  }

  if (target.role === "OWNER") {
    throw new Error("CANNOT_REMOVE_OWNER");
  }

  if (target.role !== "SUPER_ADMIN") {
    throw new Error("NOT_AN_ADMIN");
  }

  await storage.updateItem("users", targetId, {
    role: "USER",
    permissions: []
  });

  await audit(actorId, "ADMIN_REMOVED", targetId);
}

async function updateUserStatus(
  actorId,
  targetId,
  status,
  permission
) {
  await requirePermission(actorId, permission);

  const target = await findUser(targetId);

  if (!target) {
    throw new Error("USER_NOT_FOUND");
  }

  if (target.role === "OWNER") {
    throw new Error("OWNER_PROTECTED");
  }

  if (target.role === "SUPER_ADMIN" && !(await isOwner(actorId))) {
    throw new Error("ADMIN_PROTECTED");
  }

  await storage.updateItem("users", targetId, {
    status
  });

  await audit(actorId, "USER_" + status, targetId);
}

async function setBadge(actorId, targetId, enabled) {
  await requirePermission(actorId, "users.badge");

  const target = await findUser(targetId);

  if (!target) {
    throw new Error("USER_NOT_FOUND");
  }

  await storage.updateItem("users", targetId, {
    blueBadge: Boolean(enabled)
  });

  await audit(
    actorId,
    enabled ? "BADGE_GRANTED" : "BADGE_REMOVED",
    targetId
  );
}

async function deleteUser(actorId, targetId) {
  await requirePermission(actorId, "users.delete");

  const target = await findUser(targetId);

  if (!target) {
    throw new Error("USER_NOT_FOUND");
  }

  if (target.role === "OWNER") {
    throw new Error("OWNER_PROTECTED");
  }

  if (target.role === "SUPER_ADMIN" && !(await isOwner(actorId))) {
    throw new Error("ADMIN_PROTECTED");
  }

  await storage.updateItem("users", targetId, {
    status: "DELETED",
    deletedAt: new Date().toISOString()
  });

  await audit(actorId, "USER_DELETED", targetId);
}

async function searchUsers(actorId, query) {
  await requirePermission(actorId, "users.view");

  const users = await getUsers();
  const term = String(query || "").trim().toLowerCase();

  return users
    .filter(user =>
      user.status !== "DELETED" &&
      (
        user.username.includes(term) ||
        user.displayName.toLowerCase().includes(term) ||
        user.email.includes(term)
      )
    )
    .map(({ email, id, username, displayName, role, status, blueBadge }) => ({
      id,
      username,
      displayName,
      role,
      status,
      blueBadge
    }));
}

module.exports = {
  PERMISSIONS,
  isOwner,
  hasPermission,
  assignAdmin,
  removeAdmin,
  updateUserStatus,
  setBadge,
  deleteUser,
  searchUsers
};
      
