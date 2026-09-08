# Auditoría Automatizada de Exposición de Secretos

## 🎯 Objetivo de la Práctica
Detectar y mitigar en tiempo real una de las vulnerabilidades más críticas en el desarrollo nativo en la nube: la inyección de secretos en texto plano (contraseñas, tokens, API Keys) dentro de las variables de entorno de funciones AWS Lambda. El sistema pondrá la función comprometida en "cuarentena" bloqueando su ejecución automáticamente.

## 🏛️ Arquitectura de la Solución

Esta arquitectura impulsada por eventos actúa como un guardián de Integración Continua (CI/CD):
1. **El Sensor (AWS CloudTrail):** Monitorea las llamadas a la API de Lambda, específicamente cuando un desarrollador crea o actualiza la configuración de una función (`CreateFunction`, `UpdateFunctionConfiguration`).
2. **El Bus de Eventos (Amazon EventBridge):** Intercepta el evento y dispara el motor de seguridad.
3. **El Motor (AWS Lambda SecOps):** Analiza las variables de entorno de la nueva función. Si detecta claves sospechosas (ej. `DB_PASSWORD`), modifica la función afectada reduciendo su concurrencia reservada a `0`, aislandola para que no pueda ser ejecutada ni explotada.

# NOTA IMPORTANTE: Desplegar en **us-east-1**

## 📋 Requisitos Previos

| Servicio / Herramienta | Descripción del Requisito |
| :--- | :--- |
| **AWS CloudTrail** | Debe estar **ENCENDIDO** y registrando *Management Events* en la región donde vas a hacer la prueba. |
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
            Action: 'sts:AssumeRole'AWSTemplateFormatVersion: '2010-09-09'
Description: >
  Runbook SecOps: Detección de secretos en texto plano en variables de entorno
  de AWS Lambda y cuarentena automatizada.
  Incluye el arranque del Schema Discovery de EventBridge sobre el bus por defecto.
  La plantilla es AUTOCONTENIDA: crea su propio Trail de CloudTrail, porque sin
  un Trail registrando eventos de administración EventBridge no recibe los
  eventos 'AWS API Call via CloudTrail' y la regla no dispara nunca.

Parameters:
  NombreFuncionAuditora:
    Type: String
    Default: 'SecOps-Secrets-Exposure-Auditor'
    Description: >
      Nombre de la Lambda auditora. Se usa también para construir su ARN en la
      política de auto-protección y en el nombre del log group.

  RetencionLogsDias:
    Type: Number
    Default: 30
    AllowedValues: [1, 3, 5, 7, 14, 30, 60, 90, 180, 365]
    Description: 'Días de retención del log group de la auditora.'

  CrearCloudTrail:
    Type: String
    AllowedValues: ['true', 'false']
    Default: 'true'
    Description: >
      Crea el Trail de CloudTrail (con su bucket S3) del que depende la regla.
      Ponlo en 'false' SOLO si la cuenta ya tiene un Trail multi-region
      registrando eventos de administración, para no pagar doble entrega.

  HabilitarSchemaDiscovery:
    Type: String
    AllowedValues: ['true', 'false']
    Default: 'true'
    Description: >
      Arranca el Schema Discovery de EventBridge sobre el bus 'default'.
      Ponlo en 'false' si el discovery YA está activo en ese bus: solo se admite
      UN discoverer por bus y un segundo intento falla con ConflictException.

Conditions:
  DesplegarCloudTrail: !Equals [!Ref CrearCloudTrail, 'true']
  ArrancarDiscovery: !Equals [!Ref HabilitarSchemaDiscovery, 'true']

Resources:
  # ==============================================================================
  # 1. ROL DE EJECUCIÓN: Permisos para que SecOps audite otras Lambdas
  # ==============================================================================
  SecOpsLambdaRole:
    Type: 'AWS::IAM::Role'
    Properties:
      # Sin RoleName: CloudFormation genera uno único. Un nombre fijo hace que el
      # reintento del stack falle con AlreadyExists si un rollback dejó el rol.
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
              - Sid: 'AuditarYPonerEnCuarentena'
                Effect: Allow
                Action:
                  - 'lambda:GetFunction'
                  - 'lambda:PutFunctionConcurrency'
                Resource: '*' # La función a auditar no se conoce de antemano.
              # Defensa en profundidad: aunque fallara el guard del código, IAM
              # impide que la auditora se ponga en cuarentena a sí misma y se
              # deje inoperativa. El ARN se construye con !Sub (no !GetAtt) para
              # no crear una dependencia circular rol <-> función.
              - Sid: 'NoAutoCuarentena'
                Effect: Deny
                Action: 'lambda:PutFunctionConcurrency'
                Resource: !Sub 'arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:${NombreFuncionAuditora}'

  # ==============================================================================
  # 2. LOG GROUP: declarado explícitamente para fijar retención.
  #    Si lo crea Lambda sola, nace sin caducidad y los logs se guardan (y cobran)
  #    para siempre.
  # ==============================================================================
  AuditorLogGroup:
    Type: 'AWS::Logs::LogGroup'
    DeletionPolicy: Delete
    UpdateReplacePolicy: Delete
    Properties:
      LogGroupName: !Sub '/aws/lambda/${NombreFuncionAuditora}'
      RetentionInDays: !Ref RetencionLogsDias

  # ==============================================================================
  # 3. FUNCIÓN DE SEGURIDAD (SECOPS): El script auditor en Python
  # ==============================================================================
  SecretsAuditorFunction:
    Type: 'AWS::Lambda::Function'
    # Para que la retención aplique desde el primer log, no después.
    DependsOn: AuditorLogGroup
    Properties:
      FunctionName: !Ref NombreFuncionAuditora
      Runtime: 'python3.12'
      Handler: 'index.lambda_handler'
      Role: !GetAtt SecOpsLambdaRole.Arn
      Timeout: 30
      MemorySize: 256
      Description: 'Audita variables de entorno de Lambdas y pone en cuarentena las que exponen secretos.'
      Code:
        ZipFile: |
          import re
          import boto3
          import logging
          from botocore.exceptions import ClientError

          logger = logging.getLogger()
          logger.setLevel(logging.INFO)
          lambda_client = boto3.client('lambda')

          # Fragmentos que, en el NOMBRE de la variable, delatan un secreto en claro.
          SENSITIVE_KEYS = ('PASSWORD', 'PASSWD', 'SECRET', 'API_KEY', 'APIKEY',
                            'TOKEN', 'CREDENTIAL', 'PRIVATE_KEY')

          # Patrones que delatan un secreto por su VALOR, aunque la clave se
          # llame algo inocuo como 'CONFIG' o 'DATA'.
          VALUE_PATTERNS = (
              ('AWS Access Key ID', re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')),
              ('Clave privada PEM', re.compile(r'-----BEGIN(?: [A-Z]+)* PRIVATE KEY-----')),
          )


          def _nombre_desde_arn(valor):
              """functionName llega como nombre, ARN parcial o ARN completo con alias."""
              if not valor:
                  return None
              if ':' not in valor:
                  return valor
              return valor.split(':function:')[-1].split(':')[0]


          def _auditar(env_vars):
              """Devuelve la lista de hallazgos. NUNCA incluye el valor del secreto."""
              hallazgos = []
              for clave, valor in env_vars.items():
                  for fragmento in SENSITIVE_KEYS:
                      if fragmento in clave.upper():
                          hallazgos.append(f"{clave} [nombre sospechoso: {fragmento}]")
                          break
                  else:
                      for etiqueta, patron in VALUE_PATTERNS:
                          if isinstance(valor, str) and patron.search(valor):
                              hallazgos.append(f"{clave} [valor sospechoso: {etiqueta}]")
                              break
              return hallazgos


          def lambda_handler(event, context):
              detail = event.get('detail') or {}

              # Una llamada que FALLÓ también genera evento en CloudTrail:
              # no hay ninguna configuración nueva que auditar.
              if detail.get('errorCode'):
                  logger.info(f"Llamada fallida ({detail['errorCode']}); se omite.")
                  return {"status": "IgnoredFailedCall"}

              req_params = detail.get('requestParameters') or {}
              func_name = _nombre_desde_arn(req_params.get('functionName'))

              if not func_name:
                  logger.info("Evento sin functionName; nada que auditar.")
                  return {"status": "Ignored"}

              # El nombre propio lo da el runtime: así el guard no se desincroniza
              # si alguien renombra la función en la plantilla.
              if func_name == context.function_name:
                  return {"status": "SelfIgnored"}

              try:
                  config = lambda_client.get_function(
                      FunctionName=func_name).get('Configuration', {})
              except ClientError as e:
                  codigo = e.response.get('Error', {}).get('Code')
                  if codigo == 'ResourceNotFoundException':
                      # Se borró entre el evento y la auditoría: no es un fallo,
                      # y relanzar solo provocaría reintentos inútiles.
                      logger.info(f"'{func_name}' ya no existe; se omite.")
                      return {"status": "Vanished"}
                  logger.error(f"No se pudo leer '{func_name}': {codigo}")
                  raise

              env_vars = (config.get('Environment') or {}).get('Variables') or {}
              hallazgos = _auditar(env_vars)

              if not hallazgos:
                  logger.info(f"✅ '{func_name}' auditada: limpia "
                              f"({len(env_vars)} variables revisadas).")
                  return {"status": "Clean", "function": func_name}

              # Se listan TODOS los hallazgos, no solo el primero: el runbook
              # necesita saber cuántas credenciales hay que rotar.
              logger.warning(f"🚨 ALERTA: {len(hallazgos)} variable(s) con secretos "
                             f"en claro en '{func_name}': {', '.join(hallazgos)}")

              lambda_client.put_function_concurrency(
                  FunctionName=func_name,
                  ReservedConcurrentExecutions=0
              )
              logger.info(f"🔒 '{func_name}' en cuarentena (concurrencia reservada = 0).")
              return {"status": "Quarantined", "function": func_name,
                      "findings": hallazgos}

  # ==============================================================================
  # 4. COLA DE MENSAJES FALLIDOS: una auditoría que no se pudo entregar no puede
  #    perderse en silencio; en SecOps eso es un punto ciego.
  # ==============================================================================
  AuditorDLQ:
    Type: 'AWS::SQS::Queue'
    Properties:
      MessageRetentionPeriod: 1209600 # 14 días, el máximo
      SqsManagedSseEnabled: true

  AuditorDLQPolicy:
    Type: 'AWS::SQS::QueuePolicy'
    Properties:
      Queues:
        - !Ref AuditorDLQ
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: 'events.amazonaws.com'
            Action: 'sqs:SendMessage'
            Resource: !GetAtt AuditorDLQ.Arn
            Condition:
              ArnEquals:
                'aws:SourceArn': !GetAtt LambdaSecurityRule.Arn

  # ==============================================================================
  # 5. ROL DE INVOCACIÓN PARA EVENTBRIDGE
  #    Nota técnica: para targets de tipo Lambda, quien autoriza de verdad la
  #    invocación es la política basada en recursos del bloque 7
  #    (AWS::Lambda::Permission). EventBridge acepta este RoleArn pero no lo usa
  #    para invocar Lambda. Se incluye porque el enunciado de la práctica lo pide
  #    de forma explícita; NO elimines el Lambda::Permission o dejará de funcionar.
  # ==============================================================================
  EventBridgeInvokeRole:
    Type: 'AWS::IAM::Role'
    Properties:
      Description: 'Rol asociado al target de EventBridge que invoca la Lambda auditora.'
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service: 'events.amazonaws.com'
            Action: 'sts:AssumeRole'
            Condition:
              StringEquals:
                'aws:SourceAccount': !Ref 'AWS::AccountId'
      Policies:
        - PolicyName: 'EventBridgeInvokeLambdaPolicy'
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action: 'lambda:InvokeFunction'
                Resource: !GetAtt SecretsAuditorFunction.Arn

  # ==============================================================================
  # 6. REGLA DE EVENTBRIDGE: Interceptar cambios en Lambdas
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
          # Los eventName reales llevan sufijo de versión de API
          # (CreateFunction20150331, UpdateFunctionConfiguration20150331v2),
          # por eso se filtran por prefijo y no por igualdad.
          eventName:
            - prefix: 'CreateFunction'
            - prefix: 'UpdateFunctionConfiguration'
          # Descarta en el propio bus las llamadas que fallaron: así no se
          # invoca la Lambda para nada.
          errorCode:
            - exists: false
      Targets:
        - Arn: !GetAtt SecretsAuditorFunction.Arn
          Id: 'TargetSecOpsLambda'
          RoleArn: !GetAtt EventBridgeInvokeRole.Arn
          RetryPolicy:
            MaximumRetryAttempts: 2
            MaximumEventAgeInSeconds: 3600
          DeadLetterConfig:
            Arn: !GetAtt AuditorDLQ.Arn

  # ==============================================================================
  # 7. PERMISOS: Autorización de invocación
  # ==============================================================================
  PermissionForEventsToInvokeLambda:
    Type: 'AWS::Lambda::Permission'
    Properties:
      FunctionName: !Ref SecretsAuditorFunction
      Action: 'lambda:InvokeFunction'
      Principal: 'events.amazonaws.com'
      SourceArn: !GetAtt LambdaSecurityRule.Arn

  # ==============================================================================
  # 8. SCHEMA DISCOVERY: equivale al botón "Start discovery" de la consola.
  #    Infiere automáticamente el esquema de cada evento que atraviesa el bus y
  #    lo publica en el registro gestionado 'discovered-schemas'. Sirve para ver
  #    la forma REAL de los eventos de CloudTrail (por ejemplo, dónde viene
  #    userName) antes de escribir el EventPattern o el handler.
  # ==============================================================================
  EventBusSchemaDiscoverer:
    Type: 'AWS::EventSchemas::Discoverer'
    Condition: ArrancarDiscovery
    Properties:
      # SourceArn debe ser el ARN de un event bus, no el de una regla.
      SourceArn: !Sub 'arn:aws:events:${AWS::Region}:${AWS::AccountId}:event-bus/default'
      Description: 'Discovery de esquemas del bus por defecto - SecOps Chamo'
      CrossAccount: false
      Tags:
        - Key: 'Proyecto'
          Value: 'SecOps-Chamo'

  # ==============================================================================
  # 9. CLOUDTRAIL: la pieza sin la cual NADA de lo anterior dispara.
  #    EventBridge solo emite 'AWS API Call via CloudTrail' si hay un Trail
  #    registrando eventos de administración en la región.
  # ==============================================================================
  TrailBucket:
    Type: 'AWS::S3::Bucket'
    Condition: DesplegarCloudTrail
    DeletionPolicy: Delete
    UpdateReplacePolicy: Delete
    Properties:
      # Sin BucketName: CloudFormation genera uno único. Un nombre fijo provoca
      # un 409 'conflicting conditional operation' al reintentar el stack.
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
        IgnorePublicAcls: true
        RestrictPublicBuckets: true
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: 'AES256'
      LifecycleConfiguration:
        Rules:
          - Id: 'ExpirarLogsDeLaboratorio'
            Status: 'Enabled'
            ExpirationInDays: 7

  TrailBucketPolicy:
    Type: 'AWS::S3::BucketPolicy'
    Condition: DesplegarCloudTrail
    Properties:
      Bucket: !Ref TrailBucket
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Sid: 'AWSCloudTrailAclCheck'
            Effect: Allow
            Principal:
              Service: 'cloudtrail.amazonaws.com'
            Action: 's3:GetBucketAcl'
            Resource: !GetAtt TrailBucket.Arn
            Condition:
              StringEquals:
                'aws:SourceArn': !Sub 'arn:aws:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/SecOps-Secrets-Trail'
          - Sid: 'AWSCloudTrailWrite'
            Effect: Allow
            Principal:
              Service: 'cloudtrail.amazonaws.com'
            Action: 's3:PutObject'
            Resource: !Sub '${TrailBucket.Arn}/AWSLogs/${AWS::AccountId}/*'
            Condition:
              StringEquals:
                's3:x-amz-acl': 'bucket-owner-full-control'
                'aws:SourceArn': !Sub 'arn:aws:cloudtrail:${AWS::Region}:${AWS::AccountId}:trail/SecOps-Secrets-Trail'

  SecOpsTrail:
    Type: 'AWS::CloudTrail::Trail'
    Condition: DesplegarCloudTrail
    # Sin la política puesta antes, CloudTrail falla al validar el bucket con
    # InsufficientS3BucketPolicyException.
    DependsOn: TrailBucketPolicy
    Properties:
      TrailName: 'SecOps-Secrets-Trail'
      S3BucketName: !Ref TrailBucket
      IsLogging: true
      IsMultiRegionTrail: true
      IncludeGlobalServiceEvents: true
      EnableLogFileValidation: true

Outputs:
  FuncionAuditora:
    Description: 'Lambda que audita secretos en variables de entorno'
    Value: !Ref SecretsAuditorFunction
  GrupoDeLogs:
    Description: 'CloudWatch Log Group con el resultado de la auditoría'
    Value: !Ref AuditorLogGroup
  ColaDeFallos:
    Description: 'URL de la DLQ donde caen los eventos que no se pudieron entregar'
    Value: !Ref AuditorDLQ
  RolDelTarget:
    Description: 'Rol IAM asociado al target de EventBridge'
    Value: !GetAtt EventBridgeInvokeRole.Arn
  NombreDelTrail:
    Description: 'Trail que alimenta a EventBridge'
    Condition: DesplegarCloudTrail
    Value: !Ref SecOpsTrail
  BucketDelTrail:
    Description: 'Bucket de logs del Trail (vacíalo antes de borrar el stack)'
    Condition: DesplegarCloudTrail
    Value: !Ref TrailBucket
  DiscovererId:
    Description: 'ID del discoverer de esquemas de EventBridge'
    Condition: ArrancarDiscovery
    Value: !GetAtt EventBusSchemaDiscoverer.DiscovererId
  RegistroDeEsquemas:
    Description: 'Registro donde aparecerán los esquemas inferidos'
    Condition: ArrancarDiscovery
    Value: 'discovered-schemas'
```

### 2. Comando de Ejecución (AWS CLI)

Ejecuta el despliegue asegurándote de usar la región donde tengas CloudTrail activo:

```bash
aws cloudformation deploy \
  --template-file secrets-exposure-remediation.yaml \
  --stack-name SecOps-Secrets-Auditor \
  --capabilities CAPABILITY_NAMED_IAM \
  --region us-east-1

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