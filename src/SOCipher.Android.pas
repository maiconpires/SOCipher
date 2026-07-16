unit SOCipher.Android;

/// Nessa unit o Claude.ia brilhou malandramente

{
  ============================================================================
  SOCipher.Android
  ----------------------------------------------------------------------------
  Equivalente Android da SOCipher.Windows (que usa DPAPI). O Android não tem
  DPAPI, então o análogo funcional usado aqui é o ANDROID KEYSTORE SYSTEM:

    - É gerada uma chave AES-256 que fica ARMAZENADA DENTRO DO KEYSTORE DO
      ANDROID (provider "AndroidKeyStore"). O material da chave NUNCA sai
      em texto puro do keystore - nem para o próprio processo do app. Esse
      é o mesmo princípio da DPAPI: o segredo real fica sob custódia do
      sistema operacional, atrelado ao app + dispositivo.
    - Cada app enxerga apenas as próprias entradas no keystore (isolado por
      UID/assinatura do app), assim como a DPAPI isola por usuário/máquina.
    - Criptografia AEAD: AES/GCM/NoPadding, chave de 256 bits, IV aleatório
      de 12 bytes por operação, tag de autenticação de 128 bits.
    - O parâmetro "AEntropy" (equivalente à entropia opcional da DPAPI) é
      usado como AAD (Additional Authenticated Data) do GCM: a
      descriptografia FALHA se a entropia usada não for exatamente a mesma
      - efeito equivalente ao uso de entropia na DPAPI.
    - O parâmetro "AUseLocalMachine" existe apenas para manter a MESMA
      assinatura de TSOCipherWindows. No Android não há esse conceito
      (a chave já é isolada por app/dispositivo) - o parâmetro é ignorado.

  Requisitos:
    - Android API level >= 23 (Android 6.0) - exigência do próprio Android
      para chaves simétricas (AES) geradas via KeyGenParameterSpec.
    - Compatível com Android32 e Android64 sem diferença de código: tudo
      passa por JNI/JVM, que já abstrai a arquitetura do processador.
    - Só pode ser exercitado em dispositivo/emulador real (JNI não roda no
      editor do Delphi).

  ATENÇÃO: as classes Java abaixo (KeyGenParameterSpec, KeyGenerator,
  Cipher, GCMParameterSpec, KeyStore) são "amarradas" (bind) manualmente via
  JNI porque nem sempre estão expostas prontas em todas as versões do RTL
  Android do Delphi. Teste em dispositivo real antes de ir para produção.
  ============================================================================
}

interface

uses
  System.SysUtils,
  System.Classes,
  System.IOUtils,
  System.NetEncoding,
  Androidapi.JNIBridge,
  Androidapi.JNI.JavaTypes,
  Androidapi.Helpers;

type
  ESOCipherAndroidException = class(Exception);

  { ---- Bindings JNI mínimas para as classes Java necessárias ---- }

  { java.security.Key (marcador) }
  JKey = interface;
  JKeyClass = interface(JObjectClass)
    ['{F1A00002-0000-0000-0000-000000000001}']
  end;
  [JavaSignature('java/security/Key')]
  JKey = interface(JObject)
    ['{F1A00002-0000-0000-0000-000000000002}']
  end;
  TJKey = class(TJavaGenericImport<JKeyClass, JKey>) end;

  { javax.crypto.SecretKey (marcador) - retorno REAL de KeyGenerator.generateKey() }
  JSecretKey = interface;
  JSecretKeyClass = interface(JKeyClass)
    ['{F1A00002-0000-0000-0000-000000000003}']
  end;
  [JavaSignature('javax/crypto/SecretKey')]
  JSecretKey = interface(JKey)
    ['{F1A00002-0000-0000-0000-000000000004}']
  end;
  TJSecretKey = class(TJavaGenericImport<JSecretKeyClass, JSecretKey>) end;

  { java.security.spec.AlgorithmParameterSpec (marcador) }
  JAlgorithmParameterSpec = interface;
  JAlgorithmParameterSpecClass = interface(JObjectClass)
    ['{F1A00002-0000-0000-0000-000000000005}']
  end;
  [JavaSignature('java/security/spec/AlgorithmParameterSpec')]
  JAlgorithmParameterSpec = interface(JObject)
    ['{F1A00002-0000-0000-0000-000000000006}']
  end;
  TJAlgorithmParameterSpec = class(TJavaGenericImport<JAlgorithmParameterSpecClass, JAlgorithmParameterSpec>) end;

  { java.security.KeyStore$LoadStoreParameter (marcador, usado só para o load(null)) }
  JKeyStore_LoadStoreParameter = interface;
  JKeyStore_LoadStoreParameterClass = interface(JObjectClass)
    ['{F1A00002-0000-0000-0000-000000000007}']
  end;
  [JavaSignature('java/security/KeyStore$LoadStoreParameter')]
  JKeyStore_LoadStoreParameter = interface(JObject)
    ['{F1A00002-0000-0000-0000-000000000008}']
  end;
  TJKeyStore_LoadStoreParameter = class(TJavaGenericImport<JKeyStore_LoadStoreParameterClass, JKeyStore_LoadStoreParameter>) end;

  JKeyStore = interface;
  JKeyStoreClass = interface(JObjectClass)
    ['{F1A00001-0000-0000-0000-000000000001}']
    {class} function getInstance(&type: JString): JKeyStore; cdecl;
  end;
  [JavaSignature('java/security/KeyStore')]
  JKeyStore = interface(JObject)
    ['{F1A00001-0000-0000-0000-000000000002}']
    procedure load(param: JKeyStore_LoadStoreParameter); cdecl;    // load(null)
    function containsAlias(alias: JString): Boolean; cdecl;
    function getKey(alias: JString; password: TJavaArray<Char>): JKey; cdecl;
  end;
  TJKeyStore = class(TJavaGenericImport<JKeyStoreClass, JKeyStore>) end;

  JKeyGenParameterSpec = interface;
  JKeyGenParameterSpecClass = interface(JObjectClass)
    ['{F1A00001-0000-0000-0000-000000000003}']
  end;
  [JavaSignature('android/security/keystore/KeyGenParameterSpec')]
  JKeyGenParameterSpec = interface(JAlgorithmParameterSpec)
    ['{F1A00001-0000-0000-0000-000000000004}']
  end;
  TJKeyGenParameterSpec = class(TJavaGenericImport<JKeyGenParameterSpecClass, JKeyGenParameterSpec>) end;

  JKeyGenParameterSpec_Builder = interface;
  JKeyGenParameterSpec_BuilderClass = interface(JObjectClass)
    ['{F1A00001-0000-0000-0000-000000000005}']
    {class} function init(keystoreAlias: JString; purposes: Integer): JKeyGenParameterSpec_Builder; cdecl;
  end;
  [JavaSignature('android/security/keystore/KeyGenParameterSpec$Builder')]
  JKeyGenParameterSpec_Builder = interface(JObject)
    ['{F1A00001-0000-0000-0000-000000000006}']
    function setBlockModes(modes: TJavaObjectArray<JString>): JKeyGenParameterSpec_Builder; cdecl;
    function setEncryptionPaddings(paddings: TJavaObjectArray<JString>): JKeyGenParameterSpec_Builder; cdecl;
    function setKeySize(size: Integer): JKeyGenParameterSpec_Builder; cdecl;
    function build: JKeyGenParameterSpec; cdecl;
  end;
  TJKeyGenParameterSpec_Builder = class(TJavaGenericImport<JKeyGenParameterSpec_BuilderClass, JKeyGenParameterSpec_Builder>) end;

  JKeyGenerator = interface;
  JKeyGeneratorClass = interface(JObjectClass)
    ['{F1A00001-0000-0000-0000-000000000007}']
    {class} function getInstance(algorithm: JString; provider: JString): JKeyGenerator; cdecl;
  end;
  [JavaSignature('javax/crypto/KeyGenerator')]
  JKeyGenerator = interface(JObject)
    ['{F1A00001-0000-0000-0000-000000000008}']
    procedure init(params: JAlgorithmParameterSpec); cdecl;
    function generateKey: JSecretKey; cdecl;
  end;
  TJKeyGenerator = class(TJavaGenericImport<JKeyGeneratorClass, JKeyGenerator>) end;

  JGCMParameterSpec = interface;
  JGCMParameterSpecClass = interface(JObjectClass)
    ['{F1A00001-0000-0000-0000-000000000009}']
    {class} function init(tLen: Integer; src: TJavaArray<Byte>): JGCMParameterSpec; cdecl;
  end;
  [JavaSignature('javax/crypto/spec/GCMParameterSpec')]
  JGCMParameterSpec = interface(JAlgorithmParameterSpec)
    ['{F1A00001-0000-0000-0000-00000000000A}']
  end;
  TJGCMParameterSpec = class(TJavaGenericImport<JGCMParameterSpecClass, JGCMParameterSpec>) end;

  JCipher = interface;
  JCipherClass = interface(JObjectClass)
    ['{F1A00001-0000-0000-0000-00000000000B}']
    {class} function getInstance(transformation: JString): JCipher; cdecl;
  end;
  [JavaSignature('javax/crypto/Cipher')]
  JCipher = interface(JObject)
    ['{F1A00001-0000-0000-0000-00000000000C}']
    procedure init(opmode: Integer; key: JKey); cdecl; overload;
    procedure init(opmode: Integer; key: JKey; params: JAlgorithmParameterSpec); cdecl; overload;
    procedure updateAAD(input: TJavaArray<Byte>); cdecl;
    function doFinal(input: TJavaArray<Byte>): TJavaArray<Byte>; cdecl;
    function getIV: TJavaArray<Byte>; cdecl;
  end;
  TJCipher = class(TJavaGenericImport<JCipherClass, JCipher>) end;

  { ---- Classe pública, com a MESMA interface de TSOCipherWindows ---- }

  TSOCipherAndroid = class
  private
    class function GetOrCreateSecretKey: JKey;
  public
    class function Encrypt(const APlainText: string; const AEntropy: string = '';
      AUseLocalMachine: Boolean = False): TBytes;
    class function Decrypt(const AEncryptedData: TBytes; const AEntropy: string = '';
      AUseLocalMachine: Boolean = False): string;
    class function EncryptToBase64(const APlainText: string; const AEntropy: string = '';
      AUseLocalMachine: Boolean = False): string;
    class function DecryptFromBase64(const ABase64Data: string; const AEntropy: string = '';
      AUseLocalMachine: Boolean = False): string;
    class procedure SaveEncryptedToFile(const AFileName, APlainText: string;
      const AEntropy: string = ''; AUseLocalMachine: Boolean = False);
    class function LoadEncryptedFromFile(const AFileName: string;
      const AEntropy: string = ''; AUseLocalMachine: Boolean = False): string;
  end;

implementation

const
  ANDROID_KEYSTORE = 'AndroidKeyStore';
  ALG_AES          = 'AES';
  BLOCK_MODE_GCM   = 'GCM';
  PADDING_NONE     = 'NoPadding';
  TRANSFORMATION   = 'AES/GCM/NoPadding';
  KEY_ALIAS        = 'SOCipherAndroidKey';

  PURPOSE_ENCRYPT      = 1; // KeyProperties.PURPOSE_ENCRYPT
  PURPOSE_DECRYPT      = 2; // KeyProperties.PURPOSE_DECRYPT
  CIPHER_ENCRYPT_MODE  = 1; // Cipher.ENCRYPT_MODE
  CIPHER_DECRYPT_MODE  = 2; // Cipher.DECRYPT_MODE
  GCM_TAG_LENGTH_BITS  = 128;

{ ---- Helpers de conversão TBytes <-> TJavaArray<Byte> ---- }

function DelphiBytesToJavaArray(const ABytes: TBytes): TJavaArray<Byte>;
var
  I: Integer;
begin
  Result := TJavaArray<Byte>.Create(Length(ABytes));
  for I := 0 to Length(ABytes) - 1 do
    Result.Items[I] := ABytes[I];
end;

function JavaArrayToDelphiBytes(AArray: TJavaArray<Byte>): TBytes;
var
  I: Integer;
begin
  SetLength(Result, AArray.Length);
  for I := 0 to AArray.Length - 1 do
    Result[I] := Byte(AArray.Items[I]);
end;

{ TSOCipherAndroid }

class function TSOCipherAndroid.GetOrCreateSecretKey: JKey;
var
  KeyStore: JKeyStore;
  KeyGen: JKeyGenerator;
  Builder: JKeyGenParameterSpec_Builder;
  Spec: JKeyGenParameterSpec;
  BlockModes, Paddings: TJavaObjectArray<JString>;
begin
  KeyStore := TJKeyStore.JavaClass.getInstance(StringToJString(ANDROID_KEYSTORE));
  KeyStore.load(nil);

  if KeyStore.containsAlias(StringToJString(KEY_ALIAS)) then
  begin
    Result := KeyStore.getKey(StringToJString(KEY_ALIAS), nil);
    if Result <> nil then
      Exit;
  end;

  KeyGen := TJKeyGenerator.JavaClass.getInstance(StringToJString(ALG_AES),
    StringToJString(ANDROID_KEYSTORE));

  BlockModes := TJavaObjectArray<JString>.Create(1);
  BlockModes.Items[0] := StringToJString(BLOCK_MODE_GCM);

  Paddings := TJavaObjectArray<JString>.Create(1);
  Paddings.Items[0] := StringToJString(PADDING_NONE);

  Builder := TJKeyGenParameterSpec_Builder.JavaClass.init(
    StringToJString(KEY_ALIAS), PURPOSE_ENCRYPT or PURPOSE_DECRYPT);
  Builder.setBlockModes(BlockModes);
  Builder.setEncryptionPaddings(Paddings);
  Builder.setKeySize(256);
  Spec := Builder.build;

  KeyGen.init(Spec);
  Result := KeyGen.generateKey;

  if Result = nil then
    raise ESOCipherAndroidException.Create(
      'Não foi possível gerar/obter a chave no AndroidKeyStore.');
end;

class function TSOCipherAndroid.Encrypt(const APlainText: string; const AEntropy: string;
  AUseLocalMachine: Boolean): TBytes;
var
  Key: JKey;
  Cipher: JCipher;
  PlainJ, CipherJ, IvJ, EntropyJ: TJavaArray<Byte>;
  CipherBytes, IVBytes: TBytes;
begin
  Key := GetOrCreateSecretKey;

  Cipher := TJCipher.JavaClass.getInstance(StringToJString(TRANSFORMATION));
  Cipher.init(CIPHER_ENCRYPT_MODE, Key);

  if AEntropy <> '' then
  begin
    EntropyJ := DelphiBytesToJavaArray(TEncoding.UTF8.GetBytes(AEntropy));
    try
      Cipher.updateAAD(EntropyJ);
    finally
      EntropyJ.Free;
    end;
  end;

  PlainJ := DelphiBytesToJavaArray(TEncoding.UTF8.GetBytes(APlainText));
  try
    CipherJ := Cipher.doFinal(PlainJ);
  finally
    PlainJ.Free;
  end;

  IvJ := Cipher.getIV;
  try
    IVBytes := JavaArrayToDelphiBytes(IvJ);
    CipherBytes := JavaArrayToDelphiBytes(CipherJ);
  finally
    IvJ.Free;
    CipherJ.Free;
  end;

  // Layout do arquivo/blob: [1 byte = tamanho do IV][IV][ciphertext+tag(GCM)]
  SetLength(Result, 1 + Length(IVBytes) + Length(CipherBytes));
  Result[0] := Byte(Length(IVBytes));
  Move(IVBytes[0], Result[1], Length(IVBytes));
  if Length(CipherBytes) > 0 then
    Move(CipherBytes[0], Result[1 + Length(IVBytes)], Length(CipherBytes));
end;

class function TSOCipherAndroid.Decrypt(const AEncryptedData: TBytes; const AEntropy: string;
  AUseLocalMachine: Boolean): string;
var
  Key: JKey;
  Cipher: JCipher;
  GcmSpec: JGCMParameterSpec;
  IVLen: Integer;
  IvJ, CipherOnlyJ, EntropyJ, PlainJ: TJavaArray<Byte>;
  PlainBytes: TBytes;
begin
  if Length(AEncryptedData) = 0 then
    Exit('');

  IVLen := AEncryptedData[0];
  if Length(AEncryptedData) < 1 + IVLen then
    raise ESOCipherAndroidException.Create('Dados criptografados corrompidos ou inválidos.');

  Key := GetOrCreateSecretKey;

  IvJ := DelphiBytesToJavaArray(Copy(AEncryptedData, 1, IVLen));
  CipherOnlyJ := DelphiBytesToJavaArray(
    Copy(AEncryptedData, 1 + IVLen, Length(AEncryptedData) - 1 - IVLen));
  try
    GcmSpec := TJGCMParameterSpec.JavaClass.init(GCM_TAG_LENGTH_BITS, IvJ);

    Cipher := TJCipher.JavaClass.getInstance(StringToJString(TRANSFORMATION));
    Cipher.init(CIPHER_DECRYPT_MODE, Key, GcmSpec);

    if AEntropy <> '' then
    begin
      EntropyJ := DelphiBytesToJavaArray(TEncoding.UTF8.GetBytes(AEntropy));
      try
        Cipher.updateAAD(EntropyJ);
      finally
        EntropyJ.Free;
      end;
    end;

    try
      PlainJ := Cipher.doFinal(CipherOnlyJ);
      try
        PlainBytes := JavaArrayToDelphiBytes(PlainJ);
      finally
        PlainJ.Free;
      end;
    except
      on E: Exception do
        raise ESOCipherAndroidException.CreateFmt(
          'Falha ao descriptografar via AndroidKeyStore. Verifique se a mesma ' +
          'entropia foi usada e se o app/chave não foram removidos/reinstalados. ' +
          'Detalhe: %s', [E.Message]);
    end;
  finally
    IvJ.Free;
    CipherOnlyJ.Free;
  end;

  Result := TEncoding.UTF8.GetString(PlainBytes);
end;

class function TSOCipherAndroid.EncryptToBase64(const APlainText: string; const AEntropy: string;
  AUseLocalMachine: Boolean): string;
var
  Bytes: TBytes;
begin
  Bytes := Encrypt(APlainText, AEntropy, AUseLocalMachine);
  Result := TNetEncoding.Base64.EncodeBytesToString(Bytes);
end;

class function TSOCipherAndroid.DecryptFromBase64(const ABase64Data: string; const AEntropy: string;
  AUseLocalMachine: Boolean): string;
var
  Bytes: TBytes;
begin
  if ABase64Data = '' then
    Exit('');
  Bytes := TNetEncoding.Base64.DecodeStringToBytes(ABase64Data);
  Result := Decrypt(Bytes, AEntropy, AUseLocalMachine);
end;

class procedure TSOCipherAndroid.SaveEncryptedToFile(const AFileName, APlainText: string;
  const AEntropy: string; AUseLocalMachine: Boolean);
var
  Base64: string;
begin
  Base64 := EncryptToBase64(APlainText, AEntropy, AUseLocalMachine);
  TFile.WriteAllText(AFileName, Base64, TEncoding.UTF8);
end;

class function TSOCipherAndroid.LoadEncryptedFromFile(const AFileName: string;
  const AEntropy: string; AUseLocalMachine: Boolean): string;
var
  Base64: string;
begin
  if not TFile.Exists(AFileName) then
    raise ESOCipherAndroidException.CreateFmt('Arquivo não encontrado: %s', [AFileName]);

  Base64 := TFile.ReadAllText(AFileName, TEncoding.UTF8);
  Result := DecryptFromBase64(Base64, AEntropy, AUseLocalMachine);
end;

end.
