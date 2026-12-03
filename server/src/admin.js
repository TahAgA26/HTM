const storage = require("./storage");

const ADMIN_FEATURES_ENABLED = false;

const PERMISSIONS = [
  "users.view",
  "users.freeze",
  "users.ban",
  "users.delete",
  "users.badge",
  "admins.manage"
];

function ensureAdminEnabled() {
  if (!ADMIN_FEATURES_ENABLED) {
    throw new Error("ADMIN_SYSTEM_DISABLED");
  }
}

async function getUsers() {
  return storage.readData("users");
}

async function findUser(id) {
  const users = await getUsers();

  return users.find(user => user.id === id) || null;
}

// مالک تا زمان راه‌اندازی احراز هویت امن، تأیید نمی‌شود.
async function isOwner(actorId) {
  return false;
}

async function hasPermission(actorId, permission) {
  return false;
}

async function requirePermission(actorId, permission) {
  ensureAdminEnabled();

  if (!PERMISSIONS.includes(permission)) {
    throw new Error("INVALID_PERMISSION");
  }

  if (!await hasPermission(actorId, permission)) {
    throw new Error("PERMISSION_DENIED");
  }
}

async function assignAdmin(actorId, targetId, permissions = []) {
  ensureAdminEnabled();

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

  await storage.updateItem("users", targetId, {
    role: "SUPER_ADMIN",
    permissions: [...new Set(permissions)]
  });
}

async function removeAdmin(actorId, targetId) {
  ensureAdminEnabled();

  if (!await isOwner(actorId)) {
    throw new Error("OWNER_ONLY");
  }

  const target = await findUser(targetId);

  if (!target) {
    throw new Error("USER_NOT_FOUND");
  }

  await storage.updateItem("users", targetId, {
    role: "USER",
    permissions: []
  });
}

async function updateUserStatus(
  actorId,
  targetId,
  status,
  permission
) {
  ensureAdminEnabled();

  const allowedStatuses = [
    "ACTIVE",
    "FROZEN",
    "BANNED"
  ];

  if (!allowedStatuses.includes(status)) {
    throw new Error("INVALID_STATUS");
  }

  await requirePermission(actorId, permission);

  const target = await findUser(targetId);

  if (!target) {
    throw new Error("USER_NOT_FOUND");
  }

  if (target.role === "OWNER") {
    throw new Error("OWNER_PROTECTED");
  }

  if (target.role === "SUPER_ADMIN" && !await isOwner(actorId)) {
    throw new Error("ADMIN_PROTECTED");
  }

  await storage.updateItem("users", targetId, {
    status
  });
}

async function setBadge(actorId, targetId, enabled) {
  ensureAdminEnabled();

  await requirePermission(actorId, "users.badge");

  const target = await findUser(targetId);

  if (!target) {
    throw new Error("USER_NOT_FOUND");
  }

  await storage.updateItem("users", targetId, {
    blueBadge: Boolean(enabled)
  });
}

async function deleteUser(actorId, targetId) {
  ensureAdminEnabled();

  await requirePermission(actorId, "users.delete");

  const target = await findUser(targetId);

  if (!target) {
    throw new Error("USER_NOT_FOUND");
  }

  if (target.role === "OWNER") {
    throw new Error("OWNER_PROTECTED");
  }

  if (target.role === "SUPER_ADMIN" && !await isOwner(actorId)) {
    throw new Error("ADMIN_PROTECTED");
  }

  await storage.updateItem("users", targetId, {
    status: "DELETED",
    deletedAt: new Date().toISOString()
  });
}

async function searchUsers(actorId, query) {
  ensureAdminEnabled();

  await requirePermission(actorId, "users.view");

  const users = await getUsers();
  const term = String(query || "").trim().toLowerCase();

  return users
    .filter(user => {
      if (user.status === "DELETED") return false;

      const username = String(user.username || "").toLowerCase();
      const displayName = String(user.displayName || "").toLowerCase();
      const email = String(user.email || "").toLowerCase();

      return (
        username.includes(term) ||
        displayName.includes(term) ||
        email.includes(term)
      );
    })
    .map(user => ({
      id: user.id,
      username: user.username,
      displayName: user.displayName,
      role: user.role,
      status: user.status,
      blueBadge: Boolean(user.blueBadge)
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
