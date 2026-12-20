object frmMain: TfrmMain
  Left = 0
  Top = 0
  Caption = 'TwoLok 1.1 - two-person file lock'
  ClientHeight = 482
  ClientWidth = 560
  Color = clBtnFace
  Font.Charset = DEFAULT_CHARSET
  Font.Color = clWindowText
  Font.Height = -12
  Font.Name = 'Segoe UI'
  Font.Style = []
  Position = poScreenCenter
  OnCreate = FormCreate
  OnDestroy = FormDestroy
  TextHeight = 15
  object imgHero: TImage
    Left = 500
    Top = 2
    Width = 56
    Height = 56
    Anchors = [akTop, akRight]
    Proportional = True
    Stretch = True
  end
  object lblTitle: TLabel
    Left = 14
    Top = 2
    Width = 44
    Height = 30
    Caption = 'TwoLok'
    Font.Charset = DEFAULT_CHARSET
    Font.Color = clWindowText
    Font.Height = -22
    Font.Name = 'Segoe UI'
    Font.Style = [fsBold]
    ParentFont = False
  end
  object lblSubtitle: TLabel
    Left = 16
    Top = 33
    Width = 440
    Height = 17
    AutoSize = False
    Caption = 'Lock a file or folder so it takes two passphrases - or two key files - to open it.'
  end
  object gbPass: TGroupBox
    Left = 10
    Top = 58
    Width = 540
    Height = 100
    Anchors = [akLeft, akTop, akRight]
    Caption = 'Passphrase'
    TabOrder = 0
    object lblState1: TLabel
      Left = 2
      Top = 21
      Width = 78
      Height = 15
      Alignment = taRightJustify
      AutoSize = False
      Caption = 'Not validated'
      Font.Charset = DEFAULT_CHARSET
      Font.Color = clWindowText
      Font.Height = -12
      Font.Name = 'Segoe UI'
      Font.Style = [fsBold]
      ParentFont = False
    end
    object imgState1: TImage
      Left = 84
      Top = 15
      Width = 24
      Height = 24
      Proportional = True
      Stretch = True
    end
    object edPass1: TEdit
      Left = 114
      Top = 16
      Width = 322
      Height = 25
      Anchors = [akLeft, akTop, akRight]
      PasswordChar = '*'
      TabOrder = 0
      TextHint = 'First passphrase'
      OnChange = PassChange
    end
    object imgLock1: TImage
      Left = 444
      Top = 15
      Width = 24
      Height = 24
      Anchors = [akTop, akRight]
      Proportional = True
      Stretch = True
    end
    object btnLock1: TButton
      Left = 474
      Top = 15
      Width = 58
      Height = 27
      Anchors = [akTop, akRight]
      Caption = 'Lock 1'
      TabOrder = 1
      OnClick = LockClick
    end
    object lblState2: TLabel
      Left = 2
      Top = 51
      Width = 78
      Height = 15
      Alignment = taRightJustify
      AutoSize = False
      Caption = 'Not validated'
      Font.Charset = DEFAULT_CHARSET
      Font.Color = clWindowText
      Font.Height = -12
      Font.Name = 'Segoe UI'
      Font.Style = [fsBold]
      ParentFont = False
    end
    object imgState2: TImage
      Left = 84
      Top = 45
      Width = 24
      Height = 24
      Proportional = True
      Stretch = True
    end
    object edPass2: TEdit
      Left = 114
      Top = 46
      Width = 322
      Height = 25
      Anchors = [akLeft, akTop, akRight]
      PasswordChar = '*'
      TabOrder = 2
      TextHint = 'Second passphrase'
      OnChange = PassChange
    end
    object imgLock2: TImage
      Left = 444
      Top = 45
      Width = 24
      Height = 24
      Anchors = [akTop, akRight]
      Proportional = True
      Stretch = True
    end
    object btnLock2: TButton
      Left = 474
      Top = 45
      Width = 58
      Height = 27
      Anchors = [akTop, akRight]
      Caption = 'Lock 2'
      TabOrder = 3
      OnClick = LockClick
    end
    object chkIni: TCheckBox
      Left = 114
      Top = 76
      Width = 300
      Height = 17
      Caption = 'Create ini file (autorun.inf for a USB drive)'
      TabOrder = 4
    end
  end
  object lblFolder: TLabel
    Left = 10
    Top = 168
    Width = 40
    Height = 15
    Caption = 'Source'
    Font.Charset = DEFAULT_CHARSET
    Font.Color = clWindowText
    Font.Height = -12
    Font.Name = 'Segoe UI'
    Font.Style = [fsBold]
    ParentFont = False
  end
  object edSource: TEdit
    Left = 58
    Top = 164
    Width = 290
    Height = 25
    Anchors = [akLeft, akTop, akRight]
    TabOrder = 1
    OnExit = SourceExit
  end
  object btnFile: TButton
    Left = 354
    Top = 163
    Width = 92
    Height = 27
    Anchors = [akTop, akRight]
    Caption = 'Select file...'
    TabOrder = 2
    OnClick = FileClick
  end
  object btnBrowse: TButton
    Left = 450
    Top = 163
    Width = 100
    Height = 27
    Anchors = [akTop, akRight]
    Caption = 'Select folder...'
    TabOrder = 3
    OnClick = BrowseClick
  end
  object lvFiles: TListView
    Left = 10
    Top = 194
    Width = 540
    Height = 92
    Anchors = [akLeft, akTop, akRight, akBottom]
    Columns = <
      item
        Caption = 'File'
        Width = 390
      end
      item
        Alignment = taRightJustify
        Caption = 'Size'
        Width = 110
      end>
    OwnerData = True
    ReadOnly = True
    RowSelect = True
    TabOrder = 4
    ViewStyle = vsReport
    OnData = FilesData
  end
  object pbMain: TProgressBar
    Left = 10
    Top = 290
    Width = 540
    Height = 12
    Anchors = [akLeft, akRight, akBottom]
    TabOrder = 5
  end
  object lblInfo: TLabel
    Left = 10
    Top = 305
    Width = 540
    Height = 15
    Anchors = [akLeft, akRight, akBottom]
    AutoSize = False
    Caption = 'Choose a file or folder to lock.'
  end
  object gbEnc: TGroupBox
    Left = 10
    Top = 324
    Width = 262
    Height = 116
    Anchors = [akLeft, akBottom]
    Caption = 'Encryption Type'
    TabOrder = 6
    object lblAlgorithm: TLabel
      Left = 8
      Top = 20
      Width = 57
      Height = 15
      Caption = 'Algorithm'
      Font.Charset = DEFAULT_CHARSET
      Font.Color = clWindowText
      Font.Height = -12
      Font.Name = 'Segoe UI'
      Font.Style = [fsBold]
      ParentFont = False
    end
    object cbAlgorithm: TComboBox
      Left = 70
      Top = 16
      Width = 184
      Height = 23
      Style = csDropDownList
      TabOrder = 0
    end
    object chkKeyFile: TCheckBox
      Left = 8
      Top = 42
      Width = 248
      Height = 17
      Caption = 'Use two key files instead of passphrases'
      TabOrder = 1
      OnClick = KeyFileClick
    end
    object btnGenerate: TButton
      Left = 8
      Top = 60
      Width = 58
      Height = 24
      Caption = 'Key 1'
      Enabled = False
      TabOrder = 2
      OnClick = KeyGenClick
    end
    object edKeyName: TEdit
      Left = 70
      Top = 60
      Width = 184
      Height = 24
      Enabled = False
      ReadOnly = True
      TabOrder = 3
      TextHint = 'Press Key 1 to make the first key file'
    end
    object btnGenerate2: TButton
      Left = 8
      Top = 88
      Width = 58
      Height = 24
      Caption = 'Key 2'
      Enabled = False
      TabOrder = 4
      OnClick = KeyGenClick
    end
    object edKeyName2: TEdit
      Left = 70
      Top = 88
      Width = 184
      Height = 24
      Enabled = False
      ReadOnly = True
      TabOrder = 5
      TextHint = 'Press Key 2 to make the second key file'
    end
  end
  object gbSfx: TGroupBox
    Left = 278
    Top = 324
    Width = 272
    Height = 116
    Anchors = [akRight, akBottom]
    Caption = 'Self Extracting File'
    TabOrder = 7
    object lblName: TLabel
      Left = 8
      Top = 21
      Width = 36
      Height = 15
      Caption = 'Name:'
      Font.Charset = DEFAULT_CHARSET
      Font.Color = clWindowText
      Font.Height = -12
      Font.Name = 'Segoe UI'
      Font.Style = [fsBold]
      ParentFont = False
    end
    object edExeName: TEdit
      Left = 52
      Top = 16
      Width = 170
      Height = 25
      TabOrder = 0
    end
    object lblExt: TLabel
      Left = 228
      Top = 21
      Width = 24
      Height = 15
      Caption = '.exe'
      Font.Charset = DEFAULT_CHARSET
      Font.Color = clWindowText
      Font.Height = -12
      Font.Name = 'Segoe UI'
      Font.Style = [fsBold]
      ParentFont = False
    end
    object cbCompress: TComboBox
      Left = 8
      Top = 47
      Width = 258
      Height = 23
      Hint = 'Maximum uses LZMS (built into Windows): about 10-15% smaller for programs and documents, several times slower to lock'
      Style = csDropDownList
      ShowHint = True
      TabOrder = 1
    end
    object imgIcon: TImage
      Left = 52
      Top = 76
      Width = 32
      Height = 32
      Hint = 'Double-click to go back to the default icon'
      Proportional = True
      ShowHint = True
      Stretch = True
      OnDblClick = IconResetClick
    end
    object lblIconName: TLabel
      Left = 90
      Top = 84
      Width = 90
      Height = 15
      AutoSize = False
      Caption = 'Default Icon'
      Font.Charset = DEFAULT_CHARSET
      Font.Color = clWindowText
      Font.Height = -12
      Font.Name = 'Segoe UI'
      Font.Style = [fsBold]
      ParentFont = False
    end
    object btnIcon: TButton
      Left = 178
      Top = 79
      Width = 88
      Height = 27
      Caption = 'Choose Icon'
      TabOrder = 2
      OnClick = IconClick
    end
  end
  object btnEncrypt: TButton
    Left = 10
    Top = 446
    Width = 540
    Height = 30
    Anchors = [akLeft, akRight, akBottom]
    Caption = 'Encrypt and create the locked program'
    Font.Charset = DEFAULT_CHARSET
    Font.Color = clWindowText
    Font.Height = -14
    Font.Name = 'Segoe UI'
    Font.Style = [fsBold]
    ParentFont = False
    TabOrder = 8
    OnClick = EncryptClick
  end
end
