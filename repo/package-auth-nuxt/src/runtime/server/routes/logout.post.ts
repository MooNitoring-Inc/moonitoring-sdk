import { defineEventHandler } from 'h3'
import { useMoonitoringAuth } from '../utils/moonitoringAuth'

export default defineEventHandler(event => useMoonitoringAuth(event).logout(event))
