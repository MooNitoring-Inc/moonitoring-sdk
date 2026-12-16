/** The signed-in person, as the page may see them: never a token. */
export interface MoonitoringUser {
  sub: string
  name?: string
  email?: string
  picture?: string
}

/** A Log in as session, as the page may see it: the staff member acting and when the session ends. */
export interface MoonitoringActAs {
  /** The staff member acting as the person. */
  actor: string
  /** When the session ends, in seconds since the epoch; it is never renewed. */
  endsAt: number
}

/** The session, as the page and the app's server routes may see it: never a token. */
export interface MoonitoringSession {
  user: MoonitoringUser
  /** The Organization the session works in; `null` when the person has several and chose none. */
  activeOrganization: string | null
  /** The Log in as session, or `null` for a person's own sign-in. */
  actAs: MoonitoringActAs | null
}

/** What `GET /auth/session` answers: the session, or `null` in each field when nobody is signed in. */
export interface MoonitoringSessionAnswer {
  user: MoonitoringUser | null
  activeOrganization: string | null
  actAs: MoonitoringActAs | null
}

/** The paths of the module's server routes. */
export interface MoonitoringAuthRoutes {
  login: string
  callback: string
  logout: string
  session: string
  /** The launch address of Log in as, which the Console opens with `?session=<uuid>`. */
  actAs: string
  /** `POST` with `{ organizationId }`: switches the active Organization. */
  organization: string
}
