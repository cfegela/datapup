export type SecurityEventType =
  | 'LOGIN_SUCCESS'
  | 'LOGIN_FAILURE'
  | 'LOGOUT'
  | 'TOKEN_REFRESH'
  | 'PASSWORD_CHANGE'
  | 'USER_CREATED'
  | 'USER_UPDATED'
  | 'USER_DELETED'
  | 'ORG_DELETED'
  | 'ORG_REGISTERED'
  | 'REGISTER_FAILURE'
  | 'INVITE_CREATED'
  | 'PASSWORD_RESET'
  | 'USER_DEACTIVATED'
  | 'USER_REACTIVATED'
  | 'CF_ACCOUNT_LINKED'
  | 'CF_ACCOUNT_UPDATED'
  | 'CF_ACCOUNT_DELETED';

export function logSecurityEvent(
  event: SecurityEventType,
  userId: string | null,
  email: string,
  ip: string,
  details: string
): void {
  console.log(
    JSON.stringify({
      type: 'security_event',
      timestamp: new Date().toISOString(),
      event,
      user_id: userId,
      email,
      ip,
      details,
    })
  );
}

export function getClientIp(headers: Headers): string {
  return (
    headers.get('cf-connecting-ip') ||
    headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    headers.get('x-real-ip') ||
    'unknown'
  );
}
