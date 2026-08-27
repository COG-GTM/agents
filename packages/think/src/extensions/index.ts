export { ExtensionManager } from "./manager";
export type { ExtensionManagerOptions } from "./manager";
export { HostBridgeLoopback } from "./host-bridge";
export type { HostBridgeLoopbackProps } from "./host-bridge";
export {
  NetworkGateLoopback,
  isHostAllowed,
  normalizeAllowedHosts
} from "./network-gate";
export type { NetworkGateLoopbackProps } from "./network-gate";
export {
  createBridgeProvider,
  ExtensionContextBridge,
  ExtensionWritableBridge,
  ExtensionSkillBridge
} from "./bridge-provider";
export type {
  ExtensionManifest,
  ExtensionPermissions,
  ExtensionToolDescriptor,
  ExtensionInfo,
  ExtensionPermissionPolicy
} from "./types";
