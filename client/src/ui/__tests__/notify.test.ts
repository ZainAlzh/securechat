import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  notificationsAvailable,
  notificationPermission,
  requestNotificationPermission,
  showMessageNotification,
} from "../notify";

class FakeNotification {
  static permission: NotificationPermission = "default";
  static requestPermission = vi.fn(async () => FakeNotification.permission);
  static instances: { title: string; opts?: NotificationOptions }[] = [];
  constructor(public title: string, public opts?: NotificationOptions) {
    FakeNotification.instances.push({ title, opts });
  }
}

beforeEach(() => {
  FakeNotification.instances = [];
  FakeNotification.permission = "default";
  FakeNotification.requestPermission = vi.fn(async () => FakeNotification.permission);
  vi.stubGlobal("Notification", FakeNotification as unknown as typeof Notification);
  vi.stubGlobal("isSecureContext", true);
});
afterEach(() => vi.unstubAllGlobals());

describe("notify", () => {
  it("reports available in a secure context with Notification present", () => {
    expect(notificationsAvailable()).toBe(true);
  });
  it("reports unavailable in a non-secure context", () => {
    vi.stubGlobal("isSecureContext", false);
    expect(notificationsAvailable()).toBe(false);
    expect(notificationPermission()).toBe("unsupported");
  });
  it("requests permission via the browser API", async () => {
    FakeNotification.permission = "granted";
    FakeNotification.requestPermission = vi.fn(async () => "granted" as NotificationPermission);
    expect(await requestNotificationPermission()).toBe("granted");
    expect(FakeNotification.requestPermission).toHaveBeenCalledOnce();
  });
  it("shows a sender-only banner when granted", () => {
    FakeNotification.permission = "granted";
    showMessageNotification("bob");
    expect(FakeNotification.instances).toHaveLength(1);
    const first = FakeNotification.instances[0]!;
    expect(first.title).toBe("New message from bob");
    expect(first.opts?.body).toBeUndefined();
  });
  it("does NOT show when permission is not granted", () => {
    FakeNotification.permission = "default";
    showMessageNotification("bob");
    expect(FakeNotification.instances).toHaveLength(0);
  });
});
