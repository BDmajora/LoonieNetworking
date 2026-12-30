/*
 * PROJECT:     LiberNT WLAN Service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Element tree of a wireless profile document
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "precomp.h"
#include "profilexml.h"

#define NDEBUG
#include <debug.h>

#define WLANXML_MAX_DEPTH 64
#define WLANXML_DECLARATION L"<?xml version=\"1.0\"?>\r\n"

static const WCHAR Empty[] = L"";

typedef struct _WLANXML_READER
{
    LPCWSTR Base;
    LPCWSTR At;
    ULONG Depth;
} WLANXML_READER, *PWLANXML_READER;

typedef struct _WLANXML_WRITER
{
    LPWSTR Buffer;
    SIZE_T Length;
    SIZE_T Capacity;
    BOOL Failed;
} WLANXML_WRITER, *PWLANXML_WRITER;

static BOOL
IsSpace(WCHAR c)
{
    return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n';
}

static BOOL
IsNameCharacter(WCHAR c)
{
    return c > 0x7F || (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') ||
           c == L'_' || c == L':' || c == L'-' || c == L'.';
}

static BOOL
StartsWith(LPCWSTR Text, LPCWSTR Prefix)
{
    return wcsncmp(Text, Prefix, wcslen(Prefix)) == 0;
}

static VOID
SkipSpace(PWLANXML_READER Reader)
{
    while (IsSpace(*Reader->At))
        Reader->At++;
}

static LPWSTR
CopyRange(LPCWSTR Start, LPCWSTR End)
{
    LPWSTR Copy;

    ASSERT(End >= Start);
    Copy = HeapAlloc(GetProcessHeap(), 0, (End - Start + 1) * sizeof(WCHAR));
    if (Copy == NULL)
        return NULL;
    memcpy(Copy, Start, (End - Start) * sizeof(WCHAR));
    Copy[End - Start] = L'\0';
    return Copy;
}

static VOID
FreeText(LPWSTR Text)
{
    if (Text == NULL)
        return;
    SecureZeroMemory(Text, wcslen(Text) * sizeof(WCHAR));
    HeapFree(GetProcessHeap(), 0, Text);
}

VOID
WlanXmlFree(PWLANXML_NODE Node)
{
    if (Node == NULL)
        return;
    while (Node->Child)
    {
        PWLANXML_NODE Child = Node->Child;

        ASSERT(Child->Parent == Node);
        Node->Child = Child->Next;
        WlanXmlFree(Child);
    }
    FreeText(Node->Name);
    FreeText(Node->Attributes);
    FreeText(Node->Namespace);
    FreeText(Node->Text);
    HeapFree(GetProcessHeap(), 0, Node);
}

static BOOL
SkipMisc(PWLANXML_READER Reader)
{
    for (;;)
    {
        LPCWSTR End;

        SkipSpace(Reader);
        if (StartsWith(Reader->At, L"<!--"))
            End = wcsstr(Reader->At + 4, L"-->");
        else if (StartsWith(Reader->At, L"<?"))
            End = wcsstr(Reader->At + 2, L"?>");
        else
            return TRUE;
        if (End == NULL)
            return FALSE;
        Reader->At = End + (*End == L'-' ? 3 : 2);
    }
}

static BOOL
ReadReference(LPCWSTR *At, LPWSTR *Out)
{
    static const struct { LPCWSTR Text; WCHAR Value; } Named[] =
    {
        { L"&amp;", L'&' }, { L"&lt;", L'<' }, { L"&gt;", L'>' }, { L"&quot;", L'"' }, { L"&apos;", L'\'' }
    };
    LPCWSTR Digit;
    ULONG Base = 10, Code = 0, i;

    for (i = 0; i < ARRAYSIZE(Named); i++)
    {
        if (StartsWith(*At, Named[i].Text))
        {
            *At += wcslen(Named[i].Text);
            *(*Out)++ = Named[i].Value;
            return TRUE;
        }
    }
    if ((*At)[1] != L'#')
        return FALSE;
    Digit = *At + 2;
    if (*Digit == L'x')
    {
        Base = 16;
        Digit++;
    }
    if (*Digit == L';')
        return FALSE;
    for (; *Digit != L';'; Digit++)
    {
        ULONG Value;

        if (*Digit >= L'0' && *Digit <= L'9')
            Value = *Digit - L'0';
        else if (Base == 16 && *Digit >= L'a' && *Digit <= L'f')
            Value = *Digit - L'a' + 10;
        else if (Base == 16 && *Digit >= L'A' && *Digit <= L'F')
            Value = *Digit - L'A' + 10;
        else
            return FALSE;
        Code = Code * Base + Value;
        if (Code > 0x10FFFF)
            return FALSE;
    }
    if ((Code < 0x20 && !IsSpace((WCHAR)Code)) || (Code >= 0xD800 && Code <= 0xDFFF) || Code == 0xFFFE || Code == 0xFFFF)
        return FALSE;
    /* The reference is always longer than the one or two characters it stands for */
    if (Code > 0xFFFF)
    {
        *(*Out)++ = (WCHAR)(0xD800 + ((Code - 0x10000) >> 10));
        *(*Out)++ = (WCHAR)(0xDC00 + ((Code - 0x10000) & 0x3FF));
    }
    else
    {
        *(*Out)++ = (WCHAR)Code;
    }
    *At = Digit + 1;
    return TRUE;
}

static BOOL
ReadAttributes(PWLANXML_READER Reader, PWLANXML_NODE Node)
{
    LPCWSTR Start = Reader->At;

    for (;;)
    {
        LPCWSTR Name, NameEnd, Value;
        WCHAR Quote;

        SkipSpace(Reader);
        if (*Reader->At == L'>' || *Reader->At == L'/')
            break;
        Name = Reader->At;
        while (IsNameCharacter(*Reader->At))
            Reader->At++;
        NameEnd = Reader->At;
        if (NameEnd == Name || (Name > Reader->Base && !IsSpace(Name[-1])))
            return FALSE;
        SkipSpace(Reader);
        if (*Reader->At++ != L'=')
            return FALSE;
        SkipSpace(Reader);
        Quote = *Reader->At;
        if (Quote != L'"' && Quote != L'\'')
            return FALSE;
        Value = ++Reader->At;
        while (*Reader->At != Quote)
        {
            if (*Reader->At == L'\0' || *Reader->At == L'<')
                return FALSE;
            Reader->At++;
        }
        if (NameEnd - Name == 5 && wcsncmp(Name, L"xmlns", 5) == 0)
        {
            if (Node->Namespace)
                return FALSE;
            Node->Namespace = CopyRange(Value, Reader->At);
            if (Node->Namespace == NULL)
                return FALSE;
        }
        Reader->At++;
    }

    Node->Attributes = CopyRange(Start, Reader->At);
    if (Node->Attributes == NULL)
        return FALSE;
    if (Node->Namespace == NULL && Node->Parent && Node->Parent->Namespace)
    {
        Node->Namespace = CopyRange(Node->Parent->Namespace, Node->Parent->Namespace + wcslen(Node->Parent->Namespace));
        if (Node->Namespace == NULL)
            return FALSE;
    }
    return TRUE;
}

static VOID
TrimText(LPWSTR Text)
{
    LPWSTR Start = Text, End = Text + wcslen(Text);

    while (IsSpace(*Start))
        Start++;
    while (End > Start && IsSpace(End[-1]))
        End--;
    memmove(Text, Start, (End - Start) * sizeof(WCHAR));
    Text[End - Start] = L'\0';
}

static PWLANXML_NODE ReadElement(PWLANXML_READER Reader, PWLANXML_NODE Parent);

static BOOL
ReadContent(PWLANXML_READER Reader, PWLANXML_NODE Node)
{
    PWLANXML_NODE *Link = &Node->Child;
    LPWSTR Out, Shrunk;

    /* Decoded text is never longer than what is left of the document */
    Node->Text = HeapAlloc(GetProcessHeap(), 0, (wcslen(Reader->At) + 1) * sizeof(WCHAR));
    if (Node->Text == NULL)
        return FALSE;
    Out = Node->Text;
    for (;;)
    {
        *Out = L'\0';
        if (StartsWith(Reader->At, L"</"))
            break;
        if (StartsWith(Reader->At, L"<!--"))
        {
            LPCWSTR End = wcsstr(Reader->At + 4, L"-->");

            if (End == NULL)
                return FALSE;
            Reader->At = End + 3;
        }
        else if (StartsWith(Reader->At, L"<![CDATA["))
        {
            LPCWSTR Start = Reader->At + 9, End = wcsstr(Start, L"]]>");

            if (End == NULL)
                return FALSE;
            memcpy(Out, Start, (End - Start) * sizeof(WCHAR));
            Out += End - Start;
            Node->CharacterData = TRUE;
            Reader->At = End + 3;
        }
        else if (*Reader->At == L'<')
        {
            *Link = ReadElement(Reader, Node);
            if (*Link == NULL)
                return FALSE;
            Link = &(*Link)->Next;
        }
        else if (*Reader->At == L'&')
        {
            if (!ReadReference(&Reader->At, &Out))
                return FALSE;
        }
        else if (*Reader->At == L'\0')
        {
            return FALSE;
        }
        else
        {
            *Out++ = *Reader->At++;
        }
    }
    if (!Node->CharacterData)
        TrimText(Node->Text);
    Shrunk = HeapReAlloc(GetProcessHeap(), 0, Node->Text, (wcslen(Node->Text) + 1) * sizeof(WCHAR));
    if (Shrunk)
        Node->Text = Shrunk;
    return Node->Child == NULL || Node->Text[0] == L'\0';
}

static PWLANXML_NODE
ReadElement(PWLANXML_READER Reader, PWLANXML_NODE Parent)
{
    PWLANXML_NODE Node;
    LPCWSTR Start = Reader->At;
    SIZE_T NameLength;

    if (*Start != L'<' || !IsNameCharacter(Start[1]) || Reader->Depth >= WLANXML_MAX_DEPTH)
        return NULL;
    Node = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Node));
    if (Node == NULL)
        return NULL;
    Reader->Depth++;
    Node->Parent = Parent;
    Node->Start = Start - Reader->Base;
    Reader->At++;
    while (IsNameCharacter(*Reader->At))
        Reader->At++;
    Node->Name = CopyRange(Start + 1, Reader->At);
    if (Node->Name == NULL || !ReadAttributes(Reader, Node))
        goto Fail;

    if (*Reader->At == L'/')
    {
        if (Reader->At[1] != L'>')
            goto Fail;
        Reader->At += 2;
        Node->Text = CopyRange(Empty, Empty);
        if (Node->Text == NULL)
            goto Fail;
    }
    else
    {
        ASSERT(*Reader->At == L'>');
        Reader->At++;
        if (!ReadContent(Reader, Node))
            goto Fail;
        ASSERT(StartsWith(Reader->At, L"</"));
        Reader->At += 2;
        NameLength = wcslen(Node->Name);
        if (wcsncmp(Reader->At, Node->Name, NameLength) != 0)
            goto Fail;
        Reader->At += NameLength;
        SkipSpace(Reader);
        if (*Reader->At++ != L'>')
            goto Fail;
    }
    Node->End = Reader->At - Reader->Base;
    ASSERT(Node->End > Node->Start);
    ASSERT(Reader->Depth > 0);
    Reader->Depth--;
    return Node;

Fail:
    WlanXmlFree(Node);
    return NULL;
}

PWLANXML_NODE
WlanXmlParse(LPCWSTR Xml)
{
    WLANXML_READER Reader = { Xml, Xml, 0 };
    PWLANXML_NODE Root;

    if (*Reader.At == 0xFEFF)
        Reader.At++;
    if (!SkipMisc(&Reader))
        return NULL;
    Root = ReadElement(&Reader, NULL);
    if (Root == NULL)
        return NULL;
    ASSERT(Reader.Depth == 0);
    if (!SkipMisc(&Reader) || *Reader.At != L'\0')
    {
        WlanXmlFree(Root);
        return NULL;
    }
    return Root;
}

PWLANXML_NODE
WlanXmlChild(const WLANXML_NODE *Node, LPCWSTR Name)
{
    PWLANXML_NODE Child;

    if (Node == NULL)
        return NULL;
    for (Child = Node->Child; Child; Child = Child->Next)
    {
        if (wcscmp(Child->Name, Name) == 0)
            return Child;
    }
    return NULL;
}

LPCWSTR
WlanXmlChildText(const WLANXML_NODE *Node, LPCWSTR Name)
{
    PWLANXML_NODE Child = WlanXmlChild(Node, Name);

    return Child ? Child->Text : NULL;
}

BOOL
WlanXmlSetText(PWLANXML_NODE Node, LPCWSTR Text)
{
    LPWSTR Copy = CopyRange(Text, Text + wcslen(Text));

    ASSERT(Node->Child == NULL);
    if (Copy == NULL)
        return FALSE;
    FreeText(Node->Text);
    Node->Text = Copy;
    Node->CharacterData = Copy[0] && (IsSpace(Copy[0]) || IsSpace(Copy[wcslen(Copy) - 1]));
    return TRUE;
}

PWLANXML_NODE
WlanXmlInsertFirst(PWLANXML_NODE Parent, LPCWSTR Name, LPCWSTR Text)
{
    PWLANXML_NODE Node = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Node));

    if (Node == NULL)
        return NULL;
    Node->Name = CopyRange(Name, Name + wcslen(Name));
    Node->Attributes = CopyRange(Empty, Empty);
    Node->Text = CopyRange(Text, Text + wcslen(Text));
    if (Parent->Namespace)
        Node->Namespace = CopyRange(Parent->Namespace, Parent->Namespace + wcslen(Parent->Namespace));
    if (Node->Name == NULL || Node->Attributes == NULL || Node->Text == NULL || (Parent->Namespace && !Node->Namespace))
    {
        WlanXmlFree(Node);
        return NULL;
    }
    Node->Parent = Parent;
    Node->Next = Parent->Child;
    Parent->Child = Node;
    return Node;
}

static VOID
Append(PWLANXML_WRITER Writer, LPCWSTR Text, SIZE_T Length)
{
    if (Writer->Failed)
        return;
    if (Writer->Length + Length + 1 > Writer->Capacity)
    {
        SIZE_T Capacity = (Writer->Length + Length + 1) * 2;
        LPWSTR Buffer = HeapAlloc(GetProcessHeap(), 0, Capacity * sizeof(WCHAR));

        if (Buffer == NULL)
        {
            Writer->Failed = TRUE;
            return;
        }
        if (Writer->Buffer)
        {
            memcpy(Buffer, Writer->Buffer, (Writer->Length + 1) * sizeof(WCHAR));
            FreeText(Writer->Buffer);
        }
        Writer->Buffer = Buffer;
        Writer->Capacity = Capacity;
    }
    memcpy(Writer->Buffer + Writer->Length, Text, Length * sizeof(WCHAR));
    Writer->Length += Length;
    Writer->Buffer[Writer->Length] = L'\0';
}

static VOID
AppendText(PWLANXML_WRITER Writer, LPCWSTR Text)
{
    Append(Writer, Text, wcslen(Text));
}

static VOID
AppendEscaped(PWLANXML_WRITER Writer, LPCWSTR Text)
{
    for (; *Text; Text++)
    {
        if (*Text == L'&')
            AppendText(Writer, L"&amp;");
        else if (*Text == L'<')
            AppendText(Writer, L"&lt;");
        else if (*Text == L'>')
            AppendText(Writer, L"&gt;");
        else
            Append(Writer, Text, 1);
    }
}

static VOID
AppendIndent(PWLANXML_WRITER Writer, ULONG Depth)
{
    AppendText(Writer, L"\r\n");
    while (Depth--)
        AppendText(Writer, L"\t");
}

static VOID
AppendNode(PWLANXML_WRITER Writer, const WLANXML_NODE *Node, ULONG Depth)
{
    const WLANXML_NODE *Child;

    AppendText(Writer, L"<");
    AppendText(Writer, Node->Name);
    AppendText(Writer, Node->Attributes);
    AppendText(Writer, L">");
    for (Child = Node->Child; Child; Child = Child->Next)
    {
        ASSERT(Child->Parent == Node);
        AppendIndent(Writer, Depth + 1);
        AppendNode(Writer, Child, Depth + 1);
    }
    if (Node->Child)
    {
        AppendIndent(Writer, Depth);
    }
    else if (Node->CharacterData && wcsstr(Node->Text, L"]]>") == NULL)
    {
        AppendText(Writer, L"<![CDATA[");
        AppendText(Writer, Node->Text);
        AppendText(Writer, L"]]>");
    }
    else
    {
        AppendEscaped(Writer, Node->Text);
    }
    AppendText(Writer, L"</");
    AppendText(Writer, Node->Name);
    AppendText(Writer, L">");
}

static LPWSTR
FinishWriter(PWLANXML_WRITER Writer)
{
    if (!Writer->Failed)
        return Writer->Buffer;
    FreeText(Writer->Buffer);
    return NULL;
}

LPWSTR
WlanXmlWrite(const WLANXML_NODE *Root)
{
    WLANXML_WRITER Writer = { 0 };

    ASSERT(Root->Parent == NULL);
    AppendText(&Writer, WLANXML_DECLARATION);
    AppendNode(&Writer, Root, 0);
    AppendText(&Writer, L"\r\n");
    return FinishWriter(&Writer);
}

/* Rewrites one child of the root and leaves the rest of the document as it was given */
LPWSTR
WlanXmlWriteOver(LPCWSTR Xml, const WLANXML_NODE *Node)
{
    WLANXML_WRITER Writer = { 0 };
    const WLANXML_NODE *Root = Node->Parent;
    LPCWSTR Rest;

    ASSERT(Root != NULL && Root->Parent == NULL);
    ASSERT(Root->Start < Node->Start && Node->End < Root->End);
    ASSERT(Root->End <= wcslen(Xml));
    AppendText(&Writer, WLANXML_DECLARATION);
    Append(&Writer, Xml + Root->Start, Node->Start - Root->Start);
    AppendNode(&Writer, Node, 1);
    Rest = Xml + Node->End;
    if (*Rest == L'<')
        AppendIndent(&Writer, 1);
    Append(&Writer, Rest, Root->End - Node->End);
    AppendText(&Writer, L"\r\n");
    return FinishWriter(&Writer);
}
