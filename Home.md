# Auditoría Automatizada de Exposición de Secretos

## 🎯 Objetivo de la Práctica
Detectar y mitigar en tiempo real una de las vulnerabilidades más críticas en el desarrollo nativo en la nube: la inyección de secretos en texto plano (contraseñas, tokens, API Keys) dentro de las variables de entorno de funciones AWS Lambda. El sistema pondrá la función comprometida en "cuarentena" bloqueando su ejecución automáticamente.



## 🏛️ Arquitectura de la Solución

Esta arquitectura impulsada por eventos actúa como un guardián de Integración Continua (CI/CD):
1. **El Sensor (AWS CloudTrail):** Monitorea las llamadas a la API de Lambda, específicamente cuando un desarrollador crea o actualiza la configuración de una función (`CreateFunction`, `UpdateFunctionConfiguration`).
2. **El Bus de Eventos (Amazon EventBridge):** Intercepta el evento y dispara el motor de seguridad.
3. **El Motor (AWS Lambda SecOps):** Analiza las variables de entorno de la nueva función. Si detecta claves sospechosas (ej. `DB_PASSWORD`), modifica la función afectada reduciendo su concurrencia reservada a `0`, aislandola para que no pueda ser ejecutada ni explotada.

## 📋 Requisitos Previos

| Servicio / Herramienta | Descripción del Requisito |
| :--- | :--- |
| **AWS CloudTrail** | Debe estar **ENCENDIDO** y registrando *Management Events* en la región donde vas a hacer la prueba. |
| **Despliegue Regional** | A diferencia de IAM, AWS Lambda es un servicio regional. Puedes desplegar este stack en tu región favorita (ej. `eu-west-1` o `us-east-1`), pero asegúrate de hacer las pruebas en esa misma región. |

---

## 🚀 Despliegue de Infraestructura como Código (IaC)

### 1. Plantilla YAML (`secrets-exposure-remediation.yaml`)

Crea un archivo llamado `secrets-exposure-remediation.yaml` en tu repositorio y pega el siguiente código.

```yaml
AWSTemplateFormatVersion: '2010-09-09'
Description: >
  Runbook SecOps: Detección de secretos en texto plano en variables de entorno 
  de AWS Lambda y cuarentena automatizada.

Resources:
  # ==============================================================================
  # 1. ROL DE EJECUCIÓN: Permisos para que SecOps audite otras Lambdas
  # ==============================================================================
  SecOpsLambdaRole:
    Type: 'AWS::IAM::Role'
    Properties:
      RoleName: 'SecOpsSecretsAuditorRole'
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: 'lambda.amazonaws.com'
            Action: 'sts:AssumeRole'
      ManagedPolicyArns:
        - 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
      Policies:
        - PolicyName: 'LambdaQuarantinePolicy'
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
                  - 'lambda:GetFunction'
                  - 'lambda:PutFunctionConcurrency'
                Resource: '*' # Permitimos auditar cualquier función Lambda en la cuenta

  # ==============================================================================
  # 2. FUNCIÓN DE SEGURIDAD (SECOPS): El script auditor en Python
  # ==============================================================================
  SecretsAuditorFunction:
    Type: 'AWS::Lambda::Function'
    Properties:
      FunctionName: 'SecOps-Secrets-Exposure-Auditor'
      Runtime: 'python3.12'
      Handler: 'index.lambda_handler'
      Role: !GetAtt SecOpsLambdaRole.Arn
      Timeout: 15
      Code:
        ZipFile: |
          import boto3
          import logging

          logger = logging.getLogger()
          logger.setLevel(logging.INFO)
          lambda_client = boto3.client('lambda')

          # Patrones que consideramos "secretos mal configurados"
          SENSITIVE_KEYS = ['PASSWORD', 'DB_PASSWORD', 'SECRET', 'API_KEY', 'TOKEN', 'CREDENTIAL']

          def lambda_handler(event, context):
              try:
                  detail = event.get('detail', {})
                  
                  # CloudTrail anida el nombre de la función dependiendo de si es Create o Update
                  req_params = detail.get('requestParameters', {})
                  func_name = req_params.get('functionName')
                  
                  if not func_name:
                      logger.info("No se encontró el nombre de la función en el evento.")
                      return {"status": "Ignored"}

                  # Evitar un bucle infinito auditéndonos a nosotros mismos
                  if func_name == 'SecOps-Secrets-Exposure-Auditor':
                      return {"status": "Self-ignored"}

                  # 1. Obtener la configuración actual de la función
                  response = lambda_client.get_function(FunctionName=func_name)
                  env_vars = response.get('Configuration', {}).get('Environment', {}).get('Variables', {})

                  # 2. Auditar las llaves de las variables de entorno
                  exposed = False
                  for key in env_vars.keys():
                      if any(sensitive in key.upper() for sensitive in SENSITIVE_KEYS):
                          exposed = True
                          break
                  
                  # 3. Aplicar cuarentena si hay exposición
                  if exposed:
                      logger.warning(f"⚠️ ALERTA: Secretos en texto plano en '{func_name}'.")
                      
                      # Ponemos la concurrencia a 0 (Nadie puede invocar la función)
                      lambda_client.put_function_concurrency(
                          FunctionName=func_name,
                          ReservedConcurrentExecutions=0
                      )
                      logger.info(f"✅ Función '{func_name}' bloqueada (Concurrencia = 0).")
                      return {"status": "Quarantined", "function": func_name}
                  
                  logger.info(f"Función '{func_name}' auditada: Limpia.")
                  return {"status": "Clean"}

              except Exception as e:
                  logger.error(f"Error procesando la remediación: {str(e)}")
                  raise e

  # ==============================================================================
  # 3. REGLA DE EVENTBRIDGE: Interceptar cambios en Lambdas
  # ==============================================================================
  LambdaSecurityRule:
    Type: 'AWS::Events::Rule'
    Properties:
      Name: 'Detect-Lambda-Configuration-Changes'
      Description: 'Dispara la auditoría de secretos al crear o editar una Lambda.'
      State: 'ENABLED'
      EventPattern:
        source:
          - 'aws.lambda'
        detail-type:
          - 'AWS API Call via CloudTrail'
        detail:
          eventSource:
            - 'lambda.amazonaws.com'
          eventName:
            - prefix: 'CreateFunction'
            - prefix: 'UpdateFunctionConfiguration'
      Targets:
        - Arn: !GetAtt SecretsAuditorFunction.Arn
          Id: 'TargetSecOpsLambda'

  # ==============================================================================
  # 4. PERMISOS: Autorización de invocación
  # ==============================================================================
  PermissionForEventsToInvokeLambda:
    Type: 'AWS::Lambda::Permission'
    Properties:
      FunctionName: !Ref SecretsAuditorFunction
      Action: 'lambda:InvokeFunction'
      Principal: 'events.amazonaws.com'
      SourceArn: !GetAtt LambdaSecurityRule.Arn

```

### 2. Comando de Ejecución (AWS CLI)

Ejecuta el despliegue asegurándote de usar la región donde tengas CloudTrail activo:

```bash
aws cloudformation deploy \
  --template-file secrets-exposure-remediation.yaml \
  --stack-name SecOps-Secrets-Auditor \
  --capabilities CAPABILITY_NAMED_IAM \
  --region eu-west-1

```

---

## 🧪 Pruebas y Validación (Chaos Engineering)

Vamos a simular un error clásico de desarrollo: subir código a producción con la contraseña de la base de datos escrita directamente en la consola.

### Fase 1: El Error del Desarrollador

1. Ve a la consola de **AWS Lambda**.
2. Haz clic en **Create function (Crear función)**.
3. Elige *Author from scratch*, llámala `App-Vulnerable-Test` (usa Python 3.12 o Node.js, da igual) y créala.
4. Una vez creada, ve a la pestaña **Configuration (Configuración)** y selecciona **Environment variables (Variables de entorno)** en el menú izquierdo.
5. Haz clic en **Edit (Editar)** y añade una nueva variable:
* **Key:** `DB_PASSWORD`
* **Value:** `SuperSecreto123!`


6. Haz clic en **Save (Guardar)**.

### Fase 2: La Cuarentena Automática

Tras hacer clic en guardar, espera unos **3 a 5 segundos** y refresca por completo la página de tu navegador (F5).

> **✅ Resultado Esperado:** Observa la sección de *Concurrency (Concurrencia)* o intenta ejecutar un Test en la función. Verás que la concurrencia reservada ha sido forzada a **`0`**. AWS no permitirá que esta función procese ninguna petición hasta que un administrador revise el incidente, mitigando el riesgo de que el secreto sea volcado en los logs o capturado por un intruso.

---

## 🔍 Trazabilidad y Evidencia Forense

Para confirmar los detalles de la auditoría y demostrar el cumplimiento continuo:

1. Ve a **CloudWatch -> Log groups**.
2. Busca y entra en `/aws/lambda/SecOps-Secrets-Exposure-Auditor`.
3. Al inspeccionar el último registro, encontrarás la evidencia forense de la remediación:
```text
[WARNING] ⚠️ ALERTA: Secretos en texto plano detectados en 'App-Vulnerable-Test'.
[INFO] ✅ Función 'App-Vulnerable-Test' bloqueada (Concurrencia = 0).

```