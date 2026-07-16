unit SOCipher.windows;

{
  ============================================================================
  uCryptoDPAPI
  ----------------------------------------------------------------------------
  Wrapper para a DPAPI (Data Protection API) do Windows, usada para
  criptografar/descriptografar senhas de banco de dados que serão
  persistidas em arquivo local.

  Características:
    - Usa CryptProtectData / CryptUnprotectData (crypt32.dll).
    - Não requer chave/senha própria: a chave fica atrelada ao usuário
      (ou à máquina, se você optar pelo escopo "Local Machine") pelo
      próprio Windows.
    - Suporta "entropia" adicional (uma senha/segredo extra que você
      escolhe), o que impede que outro processo do mesmo usuário consiga
      descriptografar o dado sem conhecer essa entropia.
    - Funções utilitárias para trabalhar direto com string (Base64) e
      com arquivo.

  IMPORTANTE sobre o escopo da DPAPI:
    - Escopo de USUÁRIO (padrão): só pode ser descriptografado pelo MESMO
      usuário do Windows que criptografou, na MESMA máquina (a chave
      mestra fica no perfil do usuário). Se sua aplicação roda como
      serviço do Windows (LocalSystem) ou pode trocar de usuário, isso
      pode ser um problema.
    - Escopo de MÁQUINA (CRYPTPROTECT_LOCAL_MACHINE): qualquer usuário
      da MESMA máquina consegue descriptografar. Use quando o processo
      que grava e o que lê podem ser usuários diferentes (ex.: serviço
      rodando como usuário A, aplicação rodando como usuário B).

  Requisitos: Windows apenas (usa Winapi.Windows e crypt32.dll).
  ============================================================================
}

interface

uses
  System.SysUtils,
  System.Classes,
  System.IOUtils,
  System.NetEncoding,
  Winapi.Windows;

type
  ECryptoDPAPIException = class(Exception);

  /// <summary>
  ///   Classe estática (somente métodos de classe) para criptografar e
  ///   descriptografar dados usando a DPAPI do Windows.
  /// </summary>
  TSOCipherWindows = class
  private
    class function TryEntropyBytes(const AEntropy: string; out ABytes: TBytes): Boolean;
  public
    /// <summary>Criptografa uma string e retorna os bytes protegidos.</summary>
    /// <param name="APlainText">Texto original (ex.: a senha do banco).</param>
    /// <param name="AEntropy">Segredo adicional opcional (recomendado).</param>
    /// <param name="AUseLocalMachine">
    ///   Se True, usa escopo de máquina (qualquer usuário da máquina pode
    ///   descriptografar). Se False (padrão), usa escopo de usuário.
    /// </param>
    class function Encrypt(const APlainText: string; const AEntropy: string = '';
      AUseLocalMachine: Boolean = False): TBytes;

    /// <summary>Descriptografa bytes previamente gerados por Encrypt.</summary>
    class function Decrypt(const AEncryptedData: TBytes; const AEntropy: string = '';
      AUseLocalMachine: Boolean = False): string;

    /// <summary>Criptografa e já devolve o resultado em Base64 (fácil de salvar em arquivo texto/ini/json).</summary>
    class function EncryptToBase64(const APlainText: string; const AEntropy: string = '';
      AUseLocalMachine: Boolean = False): string;

    /// <summary>Descriptografa uma string Base64 gerada por EncryptToBase64.</summary>
    class function DecryptFromBase64(const ABase64Data: string; const AEntropy: string = '';
      AUseLocalMachine: Boolean = False): string;

    /// <summary>Criptografa o texto e salva o resultado (Base64) em um arquivo.</summary>
    class procedure SaveEncryptedToFile(const AFileName, APlainText: string;
      const AEntropy: string = ''; AUseLocalMachine: Boolean = False);

    /// <summary>Lê um arquivo gerado por SaveEncryptedToFile e devolve o texto original.</summary>
    class function LoadEncryptedFromFile(const AFileName: string;
      const AEntropy: string = ''; AUseLocalMachine: Boolean = False): string;
  end;

implementation

const
  CRYPT32 = 'crypt32.dll';
  CRYPTPROTECT_UI_FORBIDDEN  = $01; // nunca deixa o Windows exibir UI de senha
  CRYPTPROTECT_LOCAL_MACHINE = $04; // escopo de máquina em vez de usuário

type
  // Equivalente a DATA_BLOB / CRYPTOAPI_BLOB do Windows SDK
  TDataBlob = record
    cbData: DWORD;
    pbData: PByte;
  end;
  PDataBlob = ^TDataBlob;

function CryptProtectData(pDataIn: PDataBlob; szDataDescr: LPCWSTR;
  pOptionalEntropy: PDataBlob; pvReserved: Pointer; pPromptStruct: Pointer;
  dwFlags: DWORD; pDataOut: PDataBlob): BOOL; stdcall; external CRYPT32;

function CryptUnprotectData(pDataIn: PDataBlob; ppszDataDescr: PLPWSTR;
  pOptionalEntropy: PDataBlob; pvReserved: Pointer; pPromptStruct: Pointer;
  dwFlags: DWORD; pDataOut: PDataBlob): BOOL; stdcall; external CRYPT32;

{ TCryptoDPAPI }

class function TSOCipherWindows.TryEntropyBytes(const AEntropy: string; out ABytes: TBytes): Boolean;
begin
  Result := AEntropy <> '';
  if Result then
    ABytes := TEncoding.UTF8.GetBytes(AEntropy)
  else
    ABytes := nil;
end;

class function TSOCipherWindows.Encrypt(const APlainText: string; const AEntropy: string;
  AUseLocalMachine: Boolean): TBytes;
var
  InBlob, OutBlob, EntropyBlob: TDataBlob;
  PlainBytes, EntropyBytes: TBytes;
  PEntropyBlob: PDataBlob;
  Flags: DWORD;
begin
  PlainBytes := TEncoding.UTF8.GetBytes(APlainText);

  FillChar(InBlob, SizeOf(InBlob), 0);
  InBlob.cbData := Length(PlainBytes);
  if Length(PlainBytes) > 0 then
    InBlob.pbData := @PlainBytes[0]
  else
    InBlob.pbData := nil;

  if TryEntropyBytes(AEntropy, EntropyBytes) then
  begin
    FillChar(EntropyBlob, SizeOf(EntropyBlob), 0);
    EntropyBlob.cbData := Length(EntropyBytes);
    EntropyBlob.pbData := @EntropyBytes[0];
    PEntropyBlob := @EntropyBlob;
  end
  else
    PEntropyBlob := nil;

  Flags := CRYPTPROTECT_UI_FORBIDDEN;
  if AUseLocalMachine then
    Flags := Flags or CRYPTPROTECT_LOCAL_MACHINE;

  FillChar(OutBlob, SizeOf(OutBlob), 0);
  try
    if not CryptProtectData(@InBlob, 'Senha de banco de dados', PEntropyBlob, nil, nil,
      Flags, @OutBlob) then
      raise ECryptoDPAPIException.CreateFmt(
        'Falha ao criptografar dados via DPAPI (CryptProtectData). Código de erro: %d',
        [GetLastError]);

    SetLength(Result, OutBlob.cbData);
    if OutBlob.cbData > 0 then
      Move(OutBlob.pbData^, Result[0], OutBlob.cbData);
  finally
    if OutBlob.pbData <> nil then
      LocalFree(HLOCAL(OutBlob.pbData));
  end;
end;

class function TSOCipherWindows.Decrypt(const AEncryptedData: TBytes; const AEntropy: string;
  AUseLocalMachine: Boolean): string;
var
  InBlob, OutBlob, EntropyBlob: TDataBlob;
  EntropyBytes, ResultBytes: TBytes;
  PEntropyBlob: PDataBlob;
  Flags: DWORD;
begin
  if Length(AEncryptedData) = 0 then
    Exit('');

  FillChar(InBlob, SizeOf(InBlob), 0);
  InBlob.cbData := Length(AEncryptedData);
  InBlob.pbData := @AEncryptedData[0];

  if TryEntropyBytes(AEntropy, EntropyBytes) then
  begin
    FillChar(EntropyBlob, SizeOf(EntropyBlob), 0);
    EntropyBlob.cbData := Length(EntropyBytes);
    EntropyBlob.pbData := @EntropyBytes[0];
    PEntropyBlob := @EntropyBlob;
  end
  else
    PEntropyBlob := nil;

  // Flags de descriptografia: CRYPTPROTECT_LOCAL_MACHINE não é obrigatória
  // aqui (a API detecta automaticamente), mas é mantida por simetria/clareza.
  Flags := CRYPTPROTECT_UI_FORBIDDEN;
  if AUseLocalMachine then
    Flags := Flags or CRYPTPROTECT_LOCAL_MACHINE;

  FillChar(OutBlob, SizeOf(OutBlob), 0);
  try
    if not CryptUnprotectData(@InBlob, nil, PEntropyBlob, nil, nil, Flags, @OutBlob) then
      raise ECryptoDPAPIException.CreateFmt(
        'Falha ao descriptografar dados via DPAPI (CryptUnprotectData). ' +
        'Código de erro: %d. Verifique se o mesmo usuário/máquina e a mesma ' +
        'entropia usados na criptografia estão sendo usados agora.',
        [GetLastError]);

    if OutBlob.cbData > 0 then
    begin
      SetLength(ResultBytes, OutBlob.cbData);
      Move(OutBlob.pbData^, ResultBytes[0], OutBlob.cbData);
      Result := TEncoding.UTF8.GetString(ResultBytes);
    end
    else
      Result := '';
  finally
    if OutBlob.pbData <> nil then
      LocalFree(HLOCAL(OutBlob.pbData));
  end;
end;

class function TSOCipherWindows.EncryptToBase64(const APlainText: string; const AEntropy: string;
  AUseLocalMachine: Boolean): string;
var
  Bytes: TBytes;
begin
  Bytes := Encrypt(APlainText, AEntropy, AUseLocalMachine);
  Result := TNetEncoding.Base64.EncodeBytesToString(Bytes);
end;

class function TSOCipherWindows.DecryptFromBase64(const ABase64Data: string; const AEntropy: string;
  AUseLocalMachine: Boolean): string;
var
  Bytes: TBytes;
begin
  if ABase64Data = '' then
    Exit('');
  Bytes := TNetEncoding.Base64.DecodeStringToBytes(ABase64Data);
  Result := Decrypt(Bytes, AEntropy, AUseLocalMachine);
end;

class procedure TSOCipherWindows.SaveEncryptedToFile(const AFileName, APlainText: string;
  const AEntropy: string; AUseLocalMachine: Boolean);
var
  Base64: string;
begin
  Base64 := EncryptToBase64(APlainText, AEntropy, AUseLocalMachine);
  TFile.WriteAllText(AFileName, Base64, TEncoding.UTF8);
end;

class function TSOCipherWindows.LoadEncryptedFromFile(const AFileName: string;
  const AEntropy: string; AUseLocalMachine: Boolean): string;
var
  Base64: string;
begin
  if not TFile.Exists(AFileName) then
    raise ECryptoDPAPIException.CreateFmt('Arquivo não encontrado: %s', [AFileName]);

  Base64 := TFile.ReadAllText(AFileName, TEncoding.UTF8);
  Result := DecryptFromBase64(Base64, AEntropy, AUseLocalMachine);
end;

end.
