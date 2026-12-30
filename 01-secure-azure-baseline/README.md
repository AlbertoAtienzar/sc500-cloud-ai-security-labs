# Proyecto 1: Base segura en Azure (SC-500)

## Identidad y Acceso condicional (Microsoft Entra ID)

Se crearon identidades separadas por función (`usr-admin-lab`, `usr-reader-lab`), un grupo de seguridad asignable a roles (`grp-sc500-admins`) y una cuenta de emergencia sin licencia (`usr-breakglass-01`) excluida de todas las políticas.

Las directivas `CA01-Require-MFA-Admins` y `CA02-Block-Legacy-Auth` se desplegaron primero en modo *Solo informe (Report-only)* y se validaron con **What If** antes de activarlas:

![Validación de Acceso condicional con What If](assets/01-conditional-access-whatif.png)

## Validación real en registros de inicio de sesión (prueba positiva y negativa)

Tras validar con **What If**, se deshabilitaron los valores predeterminados de seguridad (*Security Defaults*) y se pasó `CA01-Require-MFA-Admins` a estado **Activado**. Después se probaron dos inicios de sesión interactivos en ventana privada y se contrastó el resultado en **Registros de inicio de sesión**:

* **`usr-admin-lab` (miembro de `grp-sc500-admins`):** Acceso condicional aplicado — `CA01-Require-MFA-Admins` exige MFA correctamente.
* **`usr-reader-lab` (usuario estándar fuera de `grp-sc500-admins`):** Acceso condicional en estado *No aplicado*, confirmando que la directiva solo afecta a identidades privilegiadas.

*(Se han ocultado la dirección IP pública y la ubicación por privacidad).*

![Comparativa en registros de inicio de sesión: CA01-Require-MFA-Admins aplicada a usr-admin-lab y no aplicada a usr-reader-lab](assets/03-conditional-access-signin-log.png)


## Privileged Identity Management (PIM) y revisión de accesos

El rol `Security Administrator` se asignó como **Elegible** (sin privilegios permanentes), exigiendo justificación y aprobación previa por parte de la cuenta administradora principal. Además, se configuró la revisión mensual `AR01-SC500-Admins-Monthly` sobre `grp-sc500-admins` con revocación automática si no hay respuesta.

![Asignación elegible en PIM para Security Administrator](assets/02-pim-eligible-role.png)

## Red privada y almacenamiento seguro

Se desplegó la red virtual `vnet-sc500-lab01` (`10.0.0.0/16`) segmentada en `snet-app` (asociada a `nsg-sc500-app`) y `snet-pe`. La cuenta de almacenamiento `stsc500lab2612` se configuró con el acceso público deshabilitado y expuesta únicamente mediante el Private Endpoint `pe-stsc500-blob` integrado con su zona DNS privada (`privatelink.blob.core.windows.net`).

![Private Endpoint aprobado en cuenta de almacenamiento sin acceso público](assets/04-storage-private-endpoint.png)


## Key Vault (RBAC, Soft Delete, Purge Protection) y cifrado CMK

Se desplegó `kv-sc500-3012` en `North Europe` usando autorización **Azure RBAC** (en lugar de *Access Policies*), con **Soft Delete** (7 días) y **Purge Protection** habilitados. Además, se configuró el cifrado en reposo de `stsc500lab2612` con la clave administrada por el cliente `cmk-storage-sc500` y se creó el secreto `sc500-demo-secret` para consumirlo desde la VM sin contraseñas.

![Cifrado CMK en Storage Account usando Azure Key Vault](assets/05-storage-cmk-keyvault.png)

### Incidencias y resolución durante el despliegue

* **Error de autenticación al vincular CMK en `stsc500lab2612`:** al guardar el cifrado con `cmk-storage-sc500`, Azure devolvió un fallo de autenticación contra `kv-sc500-3012` porque el almacén usa **Azure RBAC** y la identidad administrada de la cuenta de almacenamiento aún no tenía permisos sobre el plano de datos de claves.
* **Solución (mínimo privilegio):** se asignó únicamente el rol `Key Vault Crypto Service Encryption User` (`Usuario de cifrado del servicio de cifrado de Key Vault`) a la identidad administrada de `stsc500lab2612` en `kv-sc500-3012`, evitando conceder permisos amplios de administración.

![Error de autenticación RBAC al configurar CMK en Storage Account](assets/05a-cmk-rbac-error.png)

## Cómputo privado, Managed Identity y gobierno

Se desplegó `vm-sc500-lab01` (`Standard_B2ats_v2` en `Spain Central` por disponibilidad regional de la suscripción gratuita) sin IP pública ni puertos de entrada abiertos, con identidad administrada asignada por el sistema y el rol mínimo `Key Vault Secrets User` sobre `kv-sc500-3012`.

Mediante `Run command` se obtuvo un token desde IMDS (`169.254.169.254`) y se leyó `sc500-demo-secret` sin credenciales almacenadas:

![Lectura de secreto en Key Vault mediante Managed Identity](assets/06-vm-managed-identity-secret.png)

Por último, se asignó una directiva **Azure Policy** con efecto `Deny` sobre `rg-sc500-lab01` (`Tipos de recursos no permitidos` para `Microsoft.Network/publicIPAddresses`, comprobada al bloquear `pip-test-blocked` con `RequestDisallowedByPolicy`) y un bloqueo de eliminación (`CanNotDelete`) antes de desmontar el laboratorio:

![Bloqueo de creación de IP pública mediante Azure Policy](assets/07-policy-deny-public-ip.png)


## Evidencias adicionales de endurecimiento y pruebas

### Activación JIT en PIM y revisión de accesos

Se completó el ciclo real de activación de `Security Administrator` por `usr-admin-lab` con justificación y aprobación posterior del administrador principal, y se verificó la acción automática al cierre de `AR01-SC500-Admins-Monthly`:

![Historial de auditoría de activación y aprobación en PIM](assets/14-pim-activation-history.png)

![Configuración al finalizar de la revisión de accesos AR01-SC500-Admins-Monthly](assets/15-access-review-config.png)

### Key Vault (RBAC, Soft Delete y Purge Protection)

![Modelo de permisos Azure RBAC en Key Vault](assets/08a-kv-rbac.png)

![Eliminación temporal y protección de purga en Key Vault](assets/08b-kv-properties.png)

### Aislamiento de red, bloqueo público y resolución DNS privada

Se verificó el NSG `nsg-sc500-app` (`DenyAllInBound`), la ausencia de IP pública en `vm-sc500-lab01`, el rechazo `HTTP 403` desde Internet frente a la resolución privada `10.0.2.4` desde la VM tras vincular `vnet-sc500-lab01-vnet` a `privatelink.blob.core.windows.net`:

![Reglas de seguridad de nsg-sc500-app](assets/09-nsg-rules.png)

![Configuración de red de vm-sc500-lab01 sin IP pública](assets/10-vm-no-public-ip.png)

![Acceso HTTP 403 denegado desde Internet a stsc500lab2612](assets/12-storage-public-denied.png)

![Resolución DNS privada desde vm-sc500-lab01 hacia 10.0.2.4](assets/13-vm-private-dns-nslookup.png)

### Gobierno reproducible y bloqueo de eliminación

La definición y los parámetros aplicados se exportaron en `policies/deny-public-ip.json` y `policies/deny-public-ip.parameters.json`, y se protegió `rg-sc500-lab01` con el bloqueo `CanNotDelete` (`lock-sc500-no-delete`) antes del desmontaje final:

![Bloqueo CanNotDelete en rg-sc500-lab01](assets/11-rg-lock-cannotdelete.png)

