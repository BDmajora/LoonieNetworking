/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Element tree of a wireless profile: accepted documents, damaged ones and memory running out
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base/services/wlansvc/profilexml.c"

#define CHECK(e) do { Checks++; if (!(e)) { Failures++; printf("line %d: check failed: %s\n", __LINE__, #e); } } while (0)

static unsigned Checks, Failures, Calls, FailAt;
static LONG Blocks;

HANDLE WINAPI GetProcessHeap(VOID) { return NULL; }

/* Every block ends where its memory ends, so an address sanitizer sees any overrun */
PVOID WINAPI HeapAlloc(HANDLE Heap, DWORD Flags, SIZE_T Size)
{
    PVOID Data;

    if (++Calls == FailAt)
        return NULL;
    Data = malloc(Size);
    memset(Data, (Flags & HEAP_ZERO_MEMORY) ? 0 : 0xcc, Size);
    Blocks++;
    return Data;
}

PVOID WINAPI HeapReAlloc(HANDLE Heap, DWORD Flags, PVOID Data, SIZE_T Size)
{
    return ++Calls == FailAt ? NULL : realloc(Data, Size);
}

BOOL WINAPI HeapFree(HANDLE Heap, DWORD Flags, PVOID Data)
{
    Blocks--;
    free(Data);
    return TRUE;
}

static VOID Refused(LPCWSTR Xml)
{
    PWLANXML_NODE Root = WlanXmlParse(Xml);

    CHECK(Root == NULL);
    WlanXmlFree(Root);
    CHECK(Blocks == 0);
}

static VOID TextIs(LPCWSTR Xml, LPCWSTR Expected)
{
    PWLANXML_NODE Root = WlanXmlParse(Xml);

    CHECK(Root && wcscmp(Root->Text, Expected) == 0);
    WlanXmlFree(Root);
    CHECK(Blocks == 0);
}

static VOID TestRefused(VOID)
{
    static const LPCWSTR Damaged[] =
    {
        L"", L"  ", L"text", L"<", L"<a", L"<a>", L"<a></b>", L"<a></ab>", L"<a></a", L"<a/", L"<a/ >", L"<a><b></a></b>",
        L"<a/><b/>", L"<a/>x", L"x<a/>", L"<a>x<b/></a>", L"<a b></a>", L"<a b=c/>", L"<a b='c/>", L"<a b=\"<\"/>",
        L"<a b='1'c='2'/>", L"<a xmlns='x' xmlns='y'/>", L"<a>&</a>", L"<a>&amp</a>", L"<a>&none;</a>", L"<a>&#;</a>",
        L"<a>&#x;</a>", L"<a>&#xG;</a>", L"<a>&#0;</a>", L"<a>&#1;</a>", L"<a>&#xD800;</a>", L"<a>&#xFFFF;</a>",
        L"<a>&#x110000;</a>", L"<a>&#99999999999999999999;</a>", L"<a><!-- </a>", L"<a><![CDATA[ </a>", L"<!-- <a/>", L"<? <a/>",
    };
    WCHAR Deep[64 * 7 + 16] = L"";
    PWLANXML_NODE Root;
    ULONG Index, Depth;

    for (Index = 0; Index < ARRAYSIZE(Damaged); Index++)
        Refused(Damaged[Index]);
    for (Depth = 64; Depth <= 65; Depth++)
    {
        Deep[0] = 0;
        for (Index = 0; Index < Depth; Index++)
            wcscat(Deep, L"<a>");
        for (Index = 0; Index < Depth; Index++)
            wcscat(Deep, L"</a>");
        Root = WlanXmlParse(Deep);
        CHECK((Root != NULL) == (Depth == 64));
        WlanXmlFree(Root);
        CHECK(Blocks == 0);
    }
}

static VOID TestText(VOID)
{
    static const WCHAR Pair[] = { 0xD83D, 0xDE00, 0 };

    TextIs(L"<a/>", L"");
    TextIs(L"\xFEFF<?xml version='1.0'?><!-- - -- --><a>x</a> <!-- end -->", L"x");
    TextIs(L"<a> \r\n\tx y \r\n</a>", L"x y");
    TextIs(L"<a> \t </a>", L"");
    TextIs(L"<a>x<!-- - -->y</a>", L"xy");
    TextIs(L"<a><![CDATA[ x & <b> ]]></a>", L" x & <b> ");
    TextIs(L"<a>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;&#x63;</a>", L"<>&\"'ABc");
    TextIs(L"<a>&#x1F600;</a>", Pair);
}

static LPWSTR Rewrite(LPCWSTR Xml, BOOL Over)
{
    PWLANXML_NODE Root = WlanXmlParse(Xml), Node, Added;
    LPWSTR Out = NULL;

    if (Root)
    {
        Node = WlanXmlChild(Root, L"s");
        if (Node && WlanXmlSetText(WlanXmlChild(Node, L"n"), L"a<&>b"))
        {
            Added = WlanXmlInsertFirst(Node, L"h", L"41");
            if (Added)
            {
                CHECK(WlanXmlChild(Node, L"h") == Added && Added->Parent == Node);
                CHECK(Added->Namespace && wcscmp(Added->Namespace, L"u") == 0);
                Out = Over ? WlanXmlWriteOver(Xml, Node) : WlanXmlWrite(Root);
            }
        }
        WlanXmlFree(Root);
    }
    return Out;
}

static VOID TestWrite(VOID)
{
    static const WCHAR Xml[] = L"<?xml version=\"1.0\"?><p xmlns=\"u\"><k> 1 </k><s><n>x</n></s><c><![CDATA[ y]]></c></p>";
    static const WCHAR Whole[] =
        L"<?xml version=\"1.0\"?>\r\n<p xmlns=\"u\">\r\n\t<k>1</k>\r\n\t<s>\r\n\t\t<h>41</h>\r\n\t\t<n>a&lt;&amp;&gt;b</n>\r\n\t</s>"
        L"\r\n\t<c><![CDATA[ y]]></c>\r\n</p>\r\n";
    LPWSTR Out;
    unsigned Total, Over;

    for (Over = 0; Over < 2; Over++)
    {
        FailAt = Calls = 0;
        Out = Rewrite(Xml, Over);
        Total = Calls;
        CHECK(Out != NULL);
        if (Out && !Over)
            CHECK(wcscmp(Out, Whole) == 0);
        if (Out && Over)
            CHECK(wcsstr(Out, L"<k> 1 </k><s>") && wcsstr(Out, L"</s>\r\n\t<c><![CDATA[ y]]></c></p>") && wcsstr(Out, L"<h>41</h>"));
        FreeText(Out);
        CHECK(Blocks == 0);

        for (FailAt = 1; FailAt <= Total; FailAt++)
        {
            Calls = 0;
            FreeText(Rewrite(Xml, Over));
            CHECK(Blocks == 0);
        }
        FailAt = 0;
    }
}

int main(void)
{
    TestRefused();
    TestText();
    TestWrite();
    printf("%u checks, %u failures\n", Checks, Failures);
    return Failures != 0;
}
