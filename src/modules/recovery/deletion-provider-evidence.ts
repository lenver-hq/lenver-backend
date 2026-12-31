export const appleDeletionTerminalEvents = {
  revoked: 'DELETION_APPLE_REVOKED',
  no_credential: 'DELETION_APPLE_NO_CREDENTIAL',
  unconfirmed: 'DELETION_APPLE_UNCONFIRMED',
} as const;

export type AppleDeletionTerminal = keyof typeof appleDeletionTerminalEvents;
export type AppleDeletionTerminalEvent =
  (typeof appleDeletionTerminalEvents)[AppleDeletionTerminal];

export const appleDeletionTerminalSteps = {
  apple_revoked: appleDeletionTerminalEvents.revoked,
  apple_no_credential: appleDeletionTerminalEvents.no_credential,
  apple_unconfirmed: appleDeletionTerminalEvents.unconfirmed,
} as const;

export function appleDeletionTerminalStatus(
  eventType: string,
): AppleDeletionTerminal | undefined {
  return (
    Object.keys(appleDeletionTerminalEvents) as AppleDeletionTerminal[]
  ).find((status) => appleDeletionTerminalEvents[status] === eventType);
}
