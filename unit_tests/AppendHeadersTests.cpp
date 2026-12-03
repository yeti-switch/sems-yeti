#include "YetiTest.h"
#include "../src/SBCCallProfile.h"
#include "../src/ParamReplacer.h"

static AmSipHeaderMap evaluate(const AmSipHeaderMap &hdrs)
{
    ParamReplacerCtx ctx;
    AmSipRequest     req;
    return SBCCallProfile::evaluateHeaders(ctx, req, hdrs, "append_headers");
}

TEST_F(YetiTest, AppendHeadersEvaluate)
{
    // plain headers are kept as is
    ASSERT_EQ(evaluate({
                  {    "Allow", "INVITE, ACK" },
                  { "X-Custom",        "test" }
    }),
              (AmSipHeaderMap{ { "Allow", "INVITE, ACK" }, { "X-Custom", "test" } }));

    // empty value
    ASSERT_TRUE(evaluate({
                             { "X-Empty", "" }
    })
                    .empty());

    // escaped CRLF at the end of the value
    ASSERT_EQ(evaluate({
                  { "Allow", "INVITE, ACK\\r\\n" }
    }),
              (AmSipHeaderMap{ { "Allow", "INVITE, ACK" } }));

    // headers separated by the escaped CRLF are parsed as the single header
    ASSERT_EQ(evaluate({
                  { "Allow", "INVITE, ACK\\r\\nDiversion: <sip:1@example.com>;counter=1" }
    }),
              (AmSipHeaderMap{ { "Allow", "INVITE, ACK" }, { "Diversion", "<sip:1@example.com>;counter=1" } }));

    // empty line between headers
    ASSERT_EQ(evaluate({
                  { "Allow", "INVITE, ACK\\r\\n\\r\\nDiversion: <sip:1@example.com>;counter=1\\r\\n" }
    }),
              (AmSipHeaderMap{ { "Allow", "INVITE, ACK" }, { "Diversion", "<sip:1@example.com>;counter=1" } }));

    // header with empty value between headers
    ASSERT_EQ(evaluate({
                  { "X-A", "a\\r\\nX-Empty: \\r\\nX-B: b" }
    }),
              (AmSipHeaderMap{ { "X-A", "a" }, { "X-B", "b" } }));

    // empty first header
    ASSERT_EQ(evaluate({
                  { "X-Empty", "\\r\\nX-B: b" }
    }),
              (AmSipHeaderMap{ { "X-B", "b" } }));

    // no empty lines in the serialized result
    ASSERT_EQ(headers2string(evaluate({
                  { "Allow", "INVITE, ACK\\r\\n\\r\\nDiversion: <sip:1@example.com>;counter=1" }
    })),
              "Allow: INVITE, ACK\r\nDiversion: <sip:1@example.com>;counter=1\r\n");
}
