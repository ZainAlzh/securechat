// In-tab OS notifications via the browser Notification API ONLY (no service worker,
// no web push — see design notes + the source-scan SW ban).
// Sender-only by design: the banner can persist in the OS notification center, so we
// never put plaintext body in it. Requires a secure context (HTTPS / localhost) — the
// API is feature-detected so the UI degrades quietly over plain HTTP.
export function notificationsAvailable(): boolean {
  return (
    typeof globalThis !== "undefined" &&
    (globalThis as { isSecureContext?: boolean }).isSecureContext === true &&
    "Notification" in globalThis
  );
}

export function notificationPermission(): NotificationPermission | "unsupported" {
  if (!notificationsAvailable()) return "unsupported";
  return Notification.permission;
}

export async function requestNotificationPermission(): Promise<NotificationPermission | "unsupported"> {
  if (!notificationsAvailable()) return "unsupported";
  return Notification.requestPermission();
}

export function showMessageNotification(senderId: string): void {
  if (!notificationsAvailable() || Notification.permission !== "granted") return;
  // Title only — no body/preview (privacy: banners persist in the OS notification center).
  new Notification(`New message from ${senderId}`, { tag: "securechat-message" });
}
