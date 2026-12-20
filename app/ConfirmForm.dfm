object frmConfirm: TfrmConfirm
  Left = 0
  Top = 0
  BorderStyle = bsDialog
  Caption = 'Re-enter passphrase'
  ClientHeight = 110
  ClientWidth = 480
  Color = clBtnFace
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  Position = poOwnerFormCenter
  TextHeight = 15
  object lblPrompt: TLabel
    Left = 16
    Top = 12
    Width = 440
    Height = 15
    Caption = 'Re-enter the passphrase to validate it.'
  end
  object edConfirm: TEdit
    Left = 16
    Top = 36
    Width = 340
    Height = 25
    PasswordChar = '*'
    TabOrder = 0
  end
  object btnSubmit: TButton
    Left = 364
    Top = 35
    Width = 100
    Height = 27
    Caption = 'Submit'
    Default = True
    ModalResult = 1
    TabOrder = 1
  end
  object btnCancel: TButton
    Left = 364
    Top = 68
    Width = 100
    Height = 27
    Cancel = True
    Caption = 'Cancel'
    ModalResult = 2
    TabOrder = 2
  end
end
