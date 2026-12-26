# Proyecto 1: Base segura en Azure (SC-500)

## Identidad y Acceso condicional (Microsoft Entra ID)

Se crearon identidades separadas por función (`usr-admin-lab`, `usr-reader-lab`), un grupo de seguridad asignable a roles (`grp-sc500-admins`) y una cuenta de emergencia sin licencia (`usr-breakglass-01`) excluida de todas las políticas.

Las directivas `CA01-Require-MFA-Admins` y `CA02-Block-Legacy-Auth` se desplegaron primero en modo *Solo informe (Report-only)* y se validaron con **What If** antes de activarlas:

![Validación de Acceso condicional con What If](assets/01-conditional-access-whatif.png)


## Privileged Identity Management (PIM) y revisión de accesos

El rol `Security Administrator` se asignó como **Elegible** (sin privilegios permanentes), exigiendo justificación y aprobación previa por parte de la cuenta administradora principal. Además, se configuró la revisión mensual `AR01-SC500-Admins-Monthly` sobre `grp-sc500-admins` con revocación automática si no hay respuesta.

![Asignación elegible en PIM para Security Administrator](assets/02-pim-eligible-role.png)
