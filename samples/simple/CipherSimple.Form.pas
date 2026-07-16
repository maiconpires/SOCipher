unit CipherSimple.Form;

interface

uses
  System.SysUtils, System.Types, System.UITypes, System.Classes, System.Variants,
  FMX.Types, FMX.Controls, FMX.Forms, FMX.Graphics, FMX.Dialogs, FMX.Objects,
  FMX.StdCtrls, FMX.Edit, FMX.Controls.Presentation, FMX.Memo.Types,
  FMX.ScrollBox, FMX.Memo, FMX.Layouts;

type
  TForm1 = class(TForm)
    btnEncrypt: TButton;
    edtText: TEdit;
    Label1: TLabel;
    lblTitle: TLabel;
    Rectangle1: TRectangle;
    Label2: TLabel;
    edtCipherText: TEdit;
    btnDecrypt: TButton;
    Memo1: TMemo;
    Layout1: TLayout;
    Layout2: TLayout;
    btnSaveToFile: TButton;
    btnLoadFromFile: TButton;
    procedure btnEncryptClick(Sender: TObject);
    procedure btnDecryptClick(Sender: TObject);
    procedure btnSaveToFileClick(Sender: TObject);
    procedure btnLoadFromFileClick(Sender: TObject);
  private
    { Private declarations }
  public
    { Public declarations }
  end;

var
  Form1: TForm1;

implementation

uses SOCipher, System.IOUtils;

{$R *.fmx}

procedure TForm1.btnDecryptClick(Sender: TObject);
begin
  edtText.Text := TSOCipher.DecryptFromBase64(Memo1.Lines.Text, '123', false);
end;

procedure TForm1.btnEncryptClick(Sender: TObject);
begin
  memo1.Lines.Text := TSOCipher.EncryptToBase64(edtText.Text, '123', false);
  edtText.Text := '';
end;

procedure TForm1.btnLoadFromFileClick(Sender: TObject);
var
  FileName: String;
begin
  FileName := TPath.Combine(TPath.GetDocumentsPath, 'config.txt');
  edtText.Text :=  TSOCipher.LoadEncryptedFromFile(FileName, '123', False);
  Showmessage('LOADED: '+FileName);
end;

procedure TForm1.btnSaveToFileClick(Sender: TObject);
var
  FileName: String;
begin
  FileName := TPath.Combine(TPath.GetDocumentsPath, 'config.txt');
  TSOCipher.SaveEncryptedToFile(FileName, edtText.Text, '123', False);
  edtText.Text := '';
  Showmessage('SAVED: '+FileName);
end;

end.
