# Proyecto 1: Base segura en Azure (SC-500)

> **EN:** Security baseline for a fictional small company on Azure. It covers identity (Conditional Access, PIM, access reviews), network isolation (Private Endpoint, private DNS, NSG), data protection (Key Vault with RBAC and Purge Protection, customer-managed keys), compute hardening (no public IP, Managed Identity) and governance (Azure Policy, resource lock). Every control is validated with a real positive or negative test, and the evidence is linked below.

## Escenario y objetivo

Pyme ficticia con una aplicación web y datos de clientes en Azure. El objetivo es reducir la superficie de ataque aplicando **mínimo privilegio**, **aislamiento de red** y **cifrado con claves propias**, y demostrar con pruebas que cada control bloquea lo que debe y deja pasar lo que debe.

Dominios del SC-500 que cubre: identidad y gobierno, almacenamiento y redes, y cómputo seguro.

## Arquitectura

```mermaid
flowchart LR
  internet((Internet)) -. "HTTP 403" .-> st
  subgraph vnet["vnet-sc500-lab01 (10.0.0.0/16)"]
    subgraph app["snet-app + nsg-sc500-app"]
      vm["vm-sc500-lab01<br/>sin IP pública<br/>Managed Identity"]
    end
    subgraph pe["snet-pe"]
      pep["pe-stsc500-blob<br/>10.0.2.4"]
    end
  end
  dns["privatelink.blob.core.windows.net<br/>(DNS privado)"]
  st["stsc500lab2612<br/>acceso público deshabilitado"]
  kv["kv-sc500-3012<br/>RBAC, Soft Delete, Purge Protection"]
  vm --> pep --> st
  vm -. resuelve .-> dns
  vm -- "Managed Identity (Secrets User)" --> kv
  st -- "CMK cmk-storage-sc500" --> kv
```

## Decisiones clave

| Control | Riesgo que cubre | Por qué lo elegí |
|---|---|---|
| Acceso condicional en modo solo informe antes de activarlo | Bloquear a todos los usuarios, incluido el administrador, al activar una directiva | Ver el efecto con What If antes de aplicarlo |
| Cuenta de emergencia (break-glass) sin licencia y excluida de las directivas | Quedarse fuera del tenant si falla MFA o una directiva | Acceso de último recurso, fuera del alcance de las políticas |
| Rol elegible en PIM con justificación y aprobación | Privilegios permanentes | Acceso temporal, con rastro de quién lo activó y quién lo aprobó |
| Revisión de accesos mensual con revocación automática | Permisos que nadie revisa | Retirar el acceso si no se confirma |
| Almacenamiento sin acceso público y con Private Endpoint | Exposición de datos a Internet | El tráfico solo entra por la red privada |
| Key Vault con Azure RBAC en lugar de Access Policies | Permisos dispersos y difíciles de auditar | Un único modelo de permisos, con roles mínimos |
| Soft Delete y Purge Protection | Borrado accidental o malicioso de claves | Sin ellos, borrar la clave deja los datos cifrados con CMK irrecuperables |
| Managed Identity en la VM | Credenciales guardadas en código o variables | No hay secretos que robar ni rotar |
| Azure Policy con efecto Deny | Que alguien cree IP públicas por error | Se impide a nivel de plataforma, no solo por proceso |

## 1. Identidad y Acceso condicional (Microsoft Entra ID)

Se crearon identidades separadas por función (`usr-admin-lab`, `usr-reader-lab`), un grupo de seguridad asignable a roles (`grp-sc500-admins`) y una cuenta de emergencia sin licencia (`usr-breakglass-01`) excluida de todas las directivas.

Las directivas `CA01-Require-MFA-Admins` y `CA02-Block-Legacy-Auth` se desplegaron primero en modo *Solo informe* y se validaron con **What If**:

![Validación de Acceso condicional con What If](assets/01-conditional-access-whatif.png)

Después se deshabilitaron los valores predeterminados de seguridad (*Security Defaults*), porque no pueden convivir con Acceso condicional, y `CA01-Require-MFA-Admins` pasó a estado **Activado**. Estado final de `CA02-Block-Legacy-Auth`: **Después se deshabilitaron los valores predeterminados de seguridad (*Security Defaults*), porque no pueden convivir con Acceso condicional, y `CA01-Require-MFA-Admins` pasó a estado **Activado**. Estado final de `CA02-Block-Legacy-Auth`: se dejó en **Solo informe** porque no se disponía de un cliente de pruebas con autenticación heredada para validar el bloqueo real sin riesgo de falsos positivos.**.

**Validación en los registros de inicio de sesión** (ventana privada, dos usuarios):

- `usr-admin-lab` (miembro de `grp-sc500-admins`): la directiva se aplica y exige MFA.
- `usr-reader-lab` (fuera del grupo): la directiva figura como *No aplicada*.

![Comparativa en registros de inicio de sesión](assets/03-conditional-access-signin-log.png)

*(Se ocultaron la dirección IP pública y la ubicación por privacidad.)*

## 2. PIM y revisión de accesos

El rol `Security Administrator` se asignó como **Elegible**, sin privilegios permanentes, con justificación y aprobación previa del administrador principal.

![Asignación elegible en PIM](assets/02-pim-eligible-role.png)

Se completó el ciclo real de activación con `usr-admin-lab`: solicitud con justificación, aprobación y rol activo.

![Historial de activación y aprobación en PIM](assets/14-pim-activation-history.png)

La revisión mensual `AR01-SC500-Admins-Monthly` sobre `grp-sc500-admins` retira el acceso automáticamente si no hay respuesta. Se verificó la acción automática al cierre:

![Configuración de la revisión de accesos](assets/15-access-review-config.png)

## 3. Red privada y almacenamiento

La red virtual `vnet-sc500-lab01` (`10.0.0.0/16`) se segmentó en `snet-app`, asociada a `nsg-sc500-app`, y `snet-pe`. La cuenta `stsc500lab2612` tiene el acceso público deshabilitado y solo se expone mediante el Private Endpoint `pe-stsc500-blob`, integrado con la zona DNS privada `privatelink.blob.core.windows.net`.

![Private Endpoint aprobado en una cuenta sin acceso público](assets/04-storage-private-endpoint.png)

**Pruebas:**

- Desde Internet, el acceso a la cuenta se rechaza con **HTTP 403**.

  ![Acceso denegado desde Internet](assets/12-storage-public-denied.png)

- Desde la VM, el nombre de la cuenta resuelve a la IP privada **10.0.2.4**, tras vincular la red virtual a la zona DNS privada.

  ![Resolución DNS privada desde la VM](assets/13-vm-private-dns-nslookup.png)

- El NSG `nsg-sc500-app` mantiene la regla `DenyAllInBound` y la VM no tiene IP pública.

  ![Reglas de seguridad del NSG](assets/09-nsg-rules.png)

  ![Red de la VM sin IP pública](assets/10-vm-no-public-ip.png)

## 4. Key Vault y cifrado con clave del cliente (CMK)

`kv-sc500-3012` (`North Europe`) usa autorización **Azure RBAC** en lugar de *Access Policies*, con **Soft Delete** (7 días) y **Purge Protection** habilitados.

![Modelo de permisos Azure RBAC](assets/08a-kv-rbac.png)

![Soft Delete y Purge Protection](assets/08b-kv-properties.png)

El cifrado en reposo de `stsc500lab2612` usa la clave administrada por el cliente `cmk-storage-sc500`:

![Cifrado CMK en la cuenta de almacenamiento](assets/05-storage-cmk-keyvault.png)

### Incidencia durante el despliegue

- **Problema:** al guardar el cifrado con `cmk-storage-sc500`, Azure devolvió un error de autenticación contra `kv-sc500-3012`. El almacén usa Azure RBAC y la identidad administrada de la cuenta de almacenamiento aún no tenía permisos sobre el plano de datos de las claves.
- **Solución con mínimo privilegio:** se asignó solo el rol `Key Vault Crypto Service Encryption User` a esa identidad, sin conceder permisos de administración.

![Error de autenticación RBAC al configurar CMK](assets/05a-cmk-rbac-error.png)

## 5. Cómputo privado y Managed Identity

`vm-sc500-lab01` (`Standard_B2ats_v2`, en `Spain Central` por disponibilidad de la suscripción gratuita) no tiene IP pública ni puertos de entrada abiertos. Usa una identidad administrada asignada por el sistema con el rol mínimo `Key Vault Secrets User` sobre `kv-sc500-3012`. Las pruebas se hicieron con `Run command`.

Desde la VM se obtuvo un token de IMDS (`169.254.169.254`) y se leyó el secreto `sc500-demo-secret` **sin credenciales almacenadas**:

![Lectura de un secreto mediante Managed Identity](assets/06-vm-managed-identity-secret.png)

## 6. Gobierno: Azure Policy y bloqueo de eliminación

Se asignó sobre `rg-sc500-lab01` una directiva con efecto `Deny` (*Tipos de recursos no permitidos* para `Microsoft.Network/publicIPAddresses`). Al intentar crear `pip-test-blocked`, Azure respondió `RequestDisallowedByPolicy`:

![Creación de IP pública bloqueada por Azure Policy](assets/07-policy-deny-public-ip.png)

La definición y los parámetros se exportaron a [`deny-public-ip.json`](policies/deny-public-ip.json) y [`deny-public-ip.parameters.json`](policies/deny-public-ip.parameters.json), para que sean reproducibles. El grupo de recursos se protegió con un bloqueo `CanNotDelete` (`lock-sc500-no-delete`) hasta el desmontaje final:

![Bloqueo CanNotDelete en el grupo de recursos](assets/11-rg-lock-cannotdelete.png)

## Resumen de pruebas

| Prueba | Resultado esperado | Resultado obtenido | Evidencia |
|---|---|---|---|
| What If de CA01 y CA02 | Directivas evaluadas en solo informe | Dos directivas encontradas, en solo informe | `01` |
| Inicio de sesión de `usr-admin-lab` | Se exige MFA | CA01 aplicada | `03` |
| Inicio de sesión de `usr-reader-lab` | Sin efecto | CA01 no aplicada | `03` |
| Activación del rol en PIM | Justificación y aprobación | Ciclo completo registrado | `14` |
| Cierre de la revisión de accesos | Acción automática | Verificada | `15` |
| Acceso al almacenamiento desde Internet | Denegado | HTTP 403 | `12` |
| Resolución DNS desde la VM | IP privada | `10.0.2.4` | `13` |
| CMK sin permisos en el Key Vault | Fallo | Error de autenticación, resuelto con un rol mínimo | `05a`, `05` |
| Lectura de secreto con Managed Identity | Acceso sin credenciales | Correcto | `06` |
| Creación de una IP pública | Denegada | `RequestDisallowedByPolicy` | `07` |

## Fallos y lecciones

- **Permisos del CMK con RBAC.** Con Azure RBAC en el Key Vault, la cuenta de almacenamiento necesita un rol explícito sobre el plano de datos antes de poder usar la clave. Lo aprendí por el error, y la solución fue el rol más específico posible.
- **Región de la VM.** La disponibilidad regional de la suscripción gratuita limitó dónde se podía crear la VM, que acabó en `Spain Central`.

## Limitaciones y mejoras

- `CA01` se aplica a un grupo, no a roles de directorio. En producción añadiría también los roles privilegiados (por ejemplo, Global Administrator) para cubrir a administradores fuera del grupo.
- La cuenta break-glass está excluida de las directivas, pero no hay alerta configurada ante un inicio de sesión con ella. Sería la mejora siguiente (se podría hacer con Log Analytics y Sentinel).
- El acceso a la VM se hizo con `Run command`. En un entorno real usaría Azure Bastion o JIT.
- Solo la directiva de Azure Policy se exportó como código. El resto se configuró desde el portal.

## Limpieza

El bloqueo `CanNotDelete` impide borrar el grupo de recursos, así que hay que quitarlo antes:

```bash
az lock delete --name lock-sc500-no-delete --resource-group rg-sc500-lab01
az group delete --name rg-sc500-lab01 --yes --no-wait
```

Dos detalles al desmontar:

- Con **Purge Protection** activada, el Key Vault eliminado permanece 7 días en estado eliminado y su nombre no se puede reutilizar hasta que pase ese plazo.
- Los usuarios, grupos, directivas de Acceso condicional, la configuración de PIM y la revisión de accesos viven en el tenant de Entra, no en el grupo de recursos, y hay que eliminarlos por separado.

Coste total del laboratorio: **0,03 €** acumulados en el momento de la captura (`pe-stsc500-blob`: 0,02 €; zona DNS privada, disco de la VM, Key Vault y cuenta de almacenamiento: `< 0,01 €` cada uno; Azure tarda hasta 24 h en consolidar los últimos minutos de uso), cubiertos por los créditos gratuitos, con un presupuesto de alerta de 5 € configurado desde el principio.

![Coste total del laboratorio en Cost Management](assets/16-cost-analysis.png)


## Estructura del repositorio

```text
01-secure-azure-baseline/
├── README.md
├── assets/      capturas numeradas
└── policies/    deny-public-ip.json y sus parámetros
```
