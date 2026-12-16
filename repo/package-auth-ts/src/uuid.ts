/**
 * Whether `value` is a UUID as the access contract writes one: 36 characters, hexadecimal digits in either case,
 * with dashes at 8, 13, 18 and 23. Organization ids and Log in as sessions follow this one rule.
 */
export function isUuid(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
}
