import type { ButtonHTMLAttributes } from 'react'
import { Icon, type IconName } from './Icon'

type Props = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'default' | 'primary' | 'danger' | 'ghost'
  size?: 'sm' | 'md' | 'lg'
  icon?: IconName
}

export const buttonClass = (variant: Props['variant'] = 'default', size: Props['size'] = 'md', extra?: string) =>
  ['btn', variant !== 'default' && `btn-${variant}`, size !== 'md' && `btn-${size}`, extra].filter(Boolean).join(' ')

export function Button({ variant, size, icon, className, children, type = 'button', ...rest }: Props) {
  return (
    <button type={type} className={buttonClass(variant, size, className)} {...rest}>
      {icon && <Icon name={icon} />}
      {children}
    </button>
  )
}
