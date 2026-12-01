// A server route that calls an API on the person's behalf would read their token here.
export default defineEventHandler(async (event) => {
  const user = await getMoonitoringUser(event)
  const token = await getMoonitoringAccessToken(event)
  return { user, signedIn: token !== null }
})
