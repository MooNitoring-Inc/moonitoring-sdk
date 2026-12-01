/** The signed-in person, as the page may see them: never a token. */
export interface MoonitoringUser {
  sub: string
  name?: string
  email?: string
  picture?: string
}

/** The paths of the module's server routes. */
export interface MoonitoringAuthRoutes {
  login: string
  callback: string
  logout: string
  session: string
}
