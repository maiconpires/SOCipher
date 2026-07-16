unit SOCipher;

{
  ============================================================================
  SOCipher (fachada multiplataforma)
  ----------------------------------------------------------------------------
  Escolhe, em TEMPO DE COMPILAÇÃO, qual implementação de criptografia de
  senhas será usada:

    - Windows (Win32/Win64) -> SOCipher.Windows.TSOCipherWindows (DPAPI)
    - Android (Android32/Android64) -> SOCipher.Android.TSOCipherAndroid
      (AndroidKeyStore)

  O restante do seu código (telas, DataModules, etc.) não precisa saber
  qual plataforma está rodando: basta usar SOCipher e chamar o tipo
  TSOCipher normalmente:

      Senha := TSOCipher.LoadEncryptedFromFile(Caminho, Entropia);

  Isso é apenas um ALIAS DE TIPO (type = type), não gera nenhuma classe
  nova nem overhead em runtime - o linker só inclui no binário a unit da
  plataforma alvo (a outra nem é compilada).

  IMPORTANTE: se você compilar para uma plataforma que não seja Windows
  nem Android (ex.: macOS, iOS, Linux), este bloco abaixo vai disparar um
  erro de compilação proposital (via {$MESSAGE FATAL), para deixar claro
  que ainda não existe implementação para essa plataforma, em vez de
  falhar silenciosamente ou compilar sem TSOCipher definido.
  ============================================================================
}

interface

uses
  System.SysUtils
  {$IFDEF MSWINDOWS}
  , SOCipher.Windows
  {$ENDIF}
  {$IFDEF ANDROID}
  , SOCipher.Android
  {$ENDIF}
  ;

type
  {$IFDEF MSWINDOWS}
  /// <summary>Alias para TSOCipherWindows (DPAPI) - ativo em Win32/Win64.</summary>
  TSOCipher = SOCipher.Windows.TSOCipherWindows;
  ESOCipherException = SOCipher.Windows.ECryptoDPAPIException;
  {$ENDIF}

  {$IFDEF ANDROID}
  /// <summary>Alias para TSOCipherAndroid (AndroidKeyStore) - ativo em Android32/Android64.</summary>
  TSOCipher = SOCipher.Android.TSOCipherAndroid;
  ESOCipherException = SOCipher.Android.ESOCipherAndroidException;
  {$ENDIF}

  {$IF NOT DEFINED(MSWINDOWS) AND NOT DEFINED(ANDROID)}
    {$MESSAGE FATAL 'SOCipher: nenhuma implementação disponível para esta plataforma. Adicione uma unit SOCipher.<Plataforma> e um novo bloco {$IFDEF} aqui.'}
  {$ENDIF}

implementation

end.
