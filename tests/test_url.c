/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_check.h"
#include "xxnetlib/xxnetlib.h"

static void check_resolve(const char *base, const char *reference, const char *expected)
{
    char *result = xx_net_url_resolve(base, reference);

    if (!result || strcmp(result, expected) != 0) {
        fprintf(stderr, "resolve(\"%s\", \"%s\") = \"%s\", expected \"%s\"\n", base, reference, result ? result : "(null)", expected);
    }

    XX_CHECK(result && strcmp(result, expected) == 0);
    xx_net_free(result);
}

static void test_resolve_rfc3986(void)
{
    /* RFC 3986 section 5.4. Two deviations are deliberate: an empty path is
     * normalised to "/" ("//g" gives "http://g/"), and references that are
     * not hierarchical URLs ("g:h", "http:g") are rejected. */
    static const char base[] = "http://a/b/c/d;p?q";
    static const char *const cases[][2] = {
        {"g", "http://a/b/c/g"},
        {"./g", "http://a/b/c/g"},
        {"g/", "http://a/b/c/g/"},
        {"/g", "http://a/g"},
        {"//g", "http://g/"},
        {"?y", "http://a/b/c/d;p?y"},
        {"g?y", "http://a/b/c/g?y"},
        {"#s", "http://a/b/c/d;p?q#s"},
        {"g#s", "http://a/b/c/g#s"},
        {"g?y#s", "http://a/b/c/g?y#s"},
        {";x", "http://a/b/c/;x"},
        {"g;x", "http://a/b/c/g;x"},
        {"g;x?y#s", "http://a/b/c/g;x?y#s"},
        {"", "http://a/b/c/d;p?q"},
        {".", "http://a/b/c/"},
        {"./", "http://a/b/c/"},
        {"..", "http://a/b/"},
        {"../", "http://a/b/"},
        {"../g", "http://a/b/g"},
        {"../..", "http://a/"},
        {"../../", "http://a/"},
        {"../../g", "http://a/g"},
        {"../../../g", "http://a/g"},
        {"../../../../g", "http://a/g"},
        {"/./g", "http://a/g"},
        {"/../g", "http://a/g"},
        {"g.", "http://a/b/c/g."},
        {".g", "http://a/b/c/.g"},
        {"g..", "http://a/b/c/g.."},
        {"..g", "http://a/b/c/..g"},
        {"./../g", "http://a/b/g"},
        {"./g/.", "http://a/b/c/g/"},
        {"g/./h", "http://a/b/c/g/h"},
        {"g/../h", "http://a/b/c/h"},
        {"g;x=1/./y", "http://a/b/c/g;x=1/y"},
        {"g;x=1/../y", "http://a/b/c/y"},
        {"g?y/./x", "http://a/b/c/g?y/./x"},
        {"g?y/../x", "http://a/b/c/g?y/../x"},
        {"g#s/./x", "http://a/b/c/g#s/./x"},
        {"g#s/../x", "http://a/b/c/g#s/../x"},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        check_resolve(base, cases[i][0], cases[i][1]);
    }

    check_resolve("https://api.github.com/repos/a/b", "https://objects.example.com/x?sig=1", "https://objects.example.com/x?sig=1");
    check_resolve("https://h/a/b", "//other:8443/p", "https://other:8443/p");
    check_resolve("http://h/dir/file", "new file.txt", "http://h/dir/new%20file.txt");

    XX_CHECK(xx_net_url_resolve("http://a/b", "g:h") == NULL);
    XX_CHECK(xx_net_url_resolve("not a url", "g") == NULL);
    XX_CHECK(xx_net_url_resolve(NULL, "g") == NULL);
}

static void test_parse(void)
{
    xx_net_url_t url;
    char *text;

    xx_net_url_init(&url);

    XX_CHECK_INT(xx_net_url_parse("  HTTPS://User:Pa%20ss@Example.COM:8443/a b/c?x=1 2&y=\xC3\xA4#frag\n", &url), XX_NET_OK);
    XX_CHECK_STR(url.scheme, "https");
    XX_CHECK_STR(url.user, "User");
    XX_CHECK_STR(url.password, "Pa%20ss");
    XX_CHECK_STR(url.host, "example.com");
    XX_CHECK_INT(url.port, 8443);
    XX_CHECK(url.has_port);
    XX_CHECK_STR(url.path, "/a%20b/c");
    XX_CHECK_STR(url.query, "x=1%202&y=%C3%A4");
    XX_CHECK_STR(url.fragment, "frag");
    XX_CHECK(xx_net_url_is_secure(&url));

    text = xx_net_url_to_string(&url, true);
    XX_CHECK_STR(text, "https://User:Pa%20ss@example.com:8443/a%20b/c?x=1%202&y=%C3%A4#frag");
    xx_net_free(text);

    text = xx_net_url_to_string(&url, false);
    XX_CHECK_STR(text, "https://User:Pa%20ss@example.com:8443/a%20b/c?x=1%202&y=%C3%A4");
    xx_net_free(text);

    text = xx_net_url_request_target(&url);
    XX_CHECK_STR(text, "/a%20b/c?x=1%202&y=%C3%A4");
    xx_net_free(text);

    text = xx_net_url_authority(&url);
    XX_CHECK_STR(text, "example.com:8443");
    xx_net_free(text);

    XX_CHECK_INT(xx_net_url_parse("http://example.com", &url), XX_NET_OK);
    XX_CHECK_STR(url.path, "/");
    XX_CHECK_INT(url.port, 80);
    XX_CHECK(!url.has_port);
    XX_CHECK(url.query == NULL);
    XX_CHECK(url.fragment == NULL);
    XX_CHECK(url.user == NULL);
    XX_CHECK(!xx_net_url_is_secure(&url));

    XX_CHECK_INT(xx_net_url_parse("http://example.com:80/x?", &url), XX_NET_OK);
    XX_CHECK_STR(url.query, "");
    text = xx_net_url_to_string(&url, true);
    XX_CHECK_STR(text, "http://example.com/x?");
    xx_net_free(text);
    text = xx_net_url_authority(&url);
    XX_CHECK_STR(text, "example.com");
    xx_net_free(text);

    XX_CHECK_INT(xx_net_url_parse("http://example.com:0/", &url), XX_NET_OK);
    text = xx_net_url_to_string(&url, true);
    XX_CHECK_STR(text, "http://example.com:0/");
    xx_net_free(text);
    text = xx_net_url_authority(&url);
    XX_CHECK_STR(text, "example.com:0");
    xx_net_free(text);

    check_resolve("custom://example.com:0/a", "b", "custom://example.com:0/b");
    check_resolve("custom://example.com/a", "b", "custom://example.com/b");

    XX_CHECK_INT(xx_net_url_parse("http://[::1]:8080/", &url), XX_NET_OK);
    XX_CHECK_STR(url.host, "::1");
    XX_CHECK_INT(url.port, 8080);
    text = xx_net_url_authority(&url);
    XX_CHECK_STR(text, "[::1]:8080");
    xx_net_free(text);
    text = xx_net_url_to_string(&url, true);
    XX_CHECK_STR(text, "http://[::1]:8080/");
    xx_net_free(text);

    XX_CHECK_INT(xx_net_url_parse("http://h/100%/%41%zz", &url), XX_NET_OK);
    XX_CHECK_STR(url.path, "/100%25/%41%25zz");

    XX_CHECK_INT(xx_net_url_parse("http://h:/p", &url), XX_NET_OK);
    XX_CHECK(!url.has_port);
    XX_CHECK_INT(url.port, 80);

    XX_CHECK_INT(xx_net_url_parse("example.com/x", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK(url.scheme == NULL);
    XX_CHECK_INT(xx_net_url_parse("http://", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK_INT(xx_net_url_parse("http:///path", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK_INT(xx_net_url_parse("http://host:99999/", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK_INT(xx_net_url_parse("http://host:8x/", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK_INT(xx_net_url_parse("http://ho st/", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK_INT(xx_net_url_parse("http://[::1/", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK_INT(xx_net_url_parse("1http://x/", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK_INT(xx_net_url_parse("mailto:a@b", &url), XX_NET_ERROR_INVALID_URL);
    XX_CHECK_INT(xx_net_url_parse(NULL, &url), XX_NET_ERROR_INVALID_ARGUMENT);

    XX_CHECK_INT(xx_net_url_default_port("https"), 443);
    XX_CHECK_INT(xx_net_url_default_port("http"), 80);
    XX_CHECK_INT(xx_net_url_default_port("gopher"), 0);

    xx_net_url_free(&url);
}

static void test_origin(void)
{
    xx_net_url_t a;
    xx_net_url_t b;

    xx_net_url_init(&a);
    xx_net_url_init(&b);

    xx_net_url_parse("http://a.com/x", &a);
    xx_net_url_parse("http://A.com:80/y?z", &b);
    XX_CHECK(xx_net_url_same_origin(&a, &b));

    xx_net_url_parse("https://a.com/x", &b);
    XX_CHECK(!xx_net_url_same_origin(&a, &b));

    xx_net_url_parse("http://a.com:8080/x", &b);
    XX_CHECK(!xx_net_url_same_origin(&a, &b));

    xx_net_url_parse("http://b.com/x", &b);
    XX_CHECK(!xx_net_url_same_origin(&a, &b));

    xx_net_url_free(&a);
    xx_net_url_free(&b);
}

static void test_encoding(void)
{
    char *text;
    xx_buf_t buf;

    text = xx_net_url_encode_component("a b&c/d~-._\xC3\xA4");
    XX_CHECK_STR(text, "a%20b%26c%2Fd~-._%C3%A4");
    xx_net_free(text);

    text = xx_net_url_encode_path("/dir name/file.txt");
    XX_CHECK_STR(text, "/dir%20name/file.txt");
    xx_net_free(text);

    text = xx_net_url_encode("a=b:c", "=:");
    XX_CHECK_STR(text, "a=b:c");
    xx_net_free(text);

    text = xx_net_url_decode("a%20b+c%C3%A4", true);
    XX_CHECK_STR(text, "a b c\xC3\xA4");
    xx_net_free(text);

    text = xx_net_url_decode("a+b", false);
    XX_CHECK_STR(text, "a+b");
    xx_net_free(text);

    text = xx_net_url_decode("%zz%4", false);
    XX_CHECK_STR(text, "%zz%4");
    xx_net_free(text);

    XX_CHECK(xx_net_url_encode(NULL, NULL) == NULL);

    xx_buf_init(&buf);
    XX_CHECK(xx_net_url_append_query(&buf, "q", "hello world"));
    XX_CHECK(xx_net_url_append_query(&buf, "x", NULL));
    XX_CHECK(xx_net_url_append_query(&buf, "a&b", "="));
    XX_CHECK_STR(buf.data, "q=hello%20world&x&a%26b=%3D");
    xx_buf_free(&buf);
}

int main(void)
{
    test_parse();
    test_origin();
    test_resolve_rfc3986();
    test_encoding();

    return XX_CHECK_RESULT();
}
