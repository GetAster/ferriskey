import { CheckCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import AuthShell from '../components/auth-shell'
import { AUTH_NAMESPACE } from '../constants'

/**
 * Post-verification success screen. Reached via a redirect from
 * `/verify-email?token=…` once the backend has actually confirmed the
 * email. Kept as the React fallback when the realm admin hasn't built a
 * custom `email_verified` tree in the theme builder — when they have,
 * `<PortalLayoutWrapper>` renders the custom tree and ignores this
 * component.
 *
 * The page never starts a sign-in: the original tab resumes the login through the action cookie,
 * and a sign-in started here would fall back to the console's own client. It tells the user to
 * return to the original sign-in page instead.
 */
export default function PageEmailVerifiedFeature() {
  const { t } = useTranslation(AUTH_NAMESPACE)

  return (
    <AuthShell title={t('email_verified.title')} description={t('email_verified.return_to_sign_in')}>
      <div className='flex flex-col items-center gap-6 text-center'>
        <div className='flex h-14 w-14 items-center justify-center rounded-full bg-green-100'>
          <CheckCircle className='h-8 w-8 text-green-600' />
        </div>
      </div>
    </AuthShell>
  )
}
