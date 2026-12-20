/// <summary> "Re-enter the passphrase to validate it" dialog (Lock 1 / Lock 2). </summary>
unit ConfirmForm;

interface

uses
  System.SysUtils, System.Classes, Vcl.Forms, Vcl.Controls, Vcl.StdCtrls;

type
  TfrmConfirm = class(TForm)
    lblPrompt: TLabel;
    edConfirm: TEdit;
    btnSubmit: TButton;
    btnCancel: TButton;
  end;

/// <summary> Shows the dialog; True and the typed text when the user pressed Submit. </summary>
function AskReenter(AOwner: TComponent; const Title, Prompt: string; out Text: string): Boolean;

implementation

{$R *.dfm}

function AskReenter(AOwner: TComponent; const Title, Prompt: string; out Text: string): Boolean;
var
  F: TfrmConfirm;
begin
  F := TfrmConfirm.Create(AOwner);
  try
    F.Caption := Title;
    F.lblPrompt.Caption := Prompt;
    Result := F.ShowModal = mrOk;
    if Result then
      Text := F.edConfirm.Text
    else
      Text := '';
    F.edConfirm.Clear;
  finally
    F.Free;
  end;
end;

end.
