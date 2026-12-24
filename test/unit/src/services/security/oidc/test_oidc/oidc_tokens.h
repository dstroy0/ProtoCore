// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RS256 ID Tokens for the OIDC suite. Each token has the JOSE Header {"alg":"RS256"} and the JWS Payload of the
// PAYLOAD_ macro with the same name. OpenSSL 3.5 signed each JWS Signing Input with RSASSA-PKCS1-v1_5 SHA-256 under
// the private key of the JWK of RFC 7515 A.2. TOKEN_A2 is the token of RFC 7515 A.2, octet for octet. Thus the
// suite verifies signatures that this library did not make.

#ifndef PROTOCORE_TEST_OIDC_TOKENS_H
#define PROTOCORE_TEST_OIDC_TOKENS_H

#define PAYLOAD_A2 "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"
#define TOKEN_A2                                                                                                       \
    "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9"                 \
    "pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Q"                 \
    "c_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARN"                 \
    "PvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6I"                 \
    "eYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"

#define PAYLOAD_CLAIMS                                                                                                 \
    "{\"iss\":\"https:\\/\\/server.example.com\",\"sub\":\"24400320\",\"aud\":\"s6BhdRkqt3\",\"nonce"                  \
    "\":\"n-0S6_WzA2Mj\",\"exp\":1311281970,\"iat\":1311280970,\"email\":\"janedoe@example.com\""                      \
    "}"
#define TOKEN_CLAIMS                                                                                                   \
    "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczpcL1wvc2VydmVyLmV4YW1wbGUuY29tIiwic3ViIjoiMjQ0MDAzMjAiLCJ"                 \
    "hdWQiOiJzNkJoZFJrcXQzIiwibm9uY2UiOiJuLTBTNl9XekEyTWoiLCJleHAiOjEzMTEyODE5NzAsImlhdCI6MTMxMTI4MDk"                 \
    "3MCwiZW1haWwiOiJqYW5lZG9lQGV4YW1wbGUuY29tIn0.Jhz4UHYFpJhxHQcATHF3ncfn7i232k6SAxgbVs3k_YfGfX2zpRt"                 \
    "EGgmQWRQ0iOIo0Sfgy-i7mI8kiXjtF4r3a-G8jmdH5CZTG-NtSKOTZrwRVAgDhuaZ_FUO3DnLIJrTsehIK9r2wCX5-6qMwkF"                 \
    "jr5Z3JAc_1AZGXWonssqnxYYDSoEZegCJrj0f5KsmjTjzcCUp8O4QG9I7dO1jJlRL-6C7MYWXP1vvcsdik_Xly18KtYbANUL"                 \
    "oM1Dg06B-mJExcj3aj7M_a_dgsICj2gibEcnlqiJlB33F7B4Aawgc3fzlrf8GhnQOQk482SKK1EUFoBzS76VACiNd4LXRqI9"                 \
    "fTA"

#define PAYLOAD_LONG_CLAIMS                                                                                            \
    "{\"exp\":2000000000,\"sub\":\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"                            \
    "xxxxxxxxx\",\"email\":\"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"                             \
    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\/\"}"
#define TOKEN_LONG_CLAIMS                                                                                              \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjIwMDAwMDAwMDAsInN1YiI6Inh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh"                 \
    "4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHgiLCJlbWFpbCI6Inh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh"                 \
    "4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4XC8ifQ."                 \
    "NpycHOZXwVBbQcFzFmn94xfKDe6Lrtz2qj-aWVPR_DviSLwmFhZUL_31LZgB_ERS1j-Hp4-FpZAZ8LWOweBc_tOl2-SEaifV"                 \
    "wfgRnk_QQWRxWYgvZXe5jQYTm9QMt_Mk8_ipShcUh3lrPBJReVnWeLwjVYLNtOaYs71OoW69S-VQRJsWU4vdDVz3x0_XmE18"                 \
    "VWCBu5-y1sFCmSQpXOvxMuzpvWJkJdiQuZH-Zm8pzwUT7FH3CcFXYY1k8Hkz6GDIhph0BiwAplMOfPB6H-UAKppMsY2PPfbi"                 \
    "ThQkaAEst2GpGUHIaPIBMAhRG1c1fMPT2v1cIqEmmIiaTixN9ghVmg"

#define PAYLOAD_AUD_STRING "{\"aud\":\"client-1\",\"exp\":2000000000}"
#define TOKEN_AUD_STRING                                                                                               \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJjbGllbnQtMSIsImV4cCI6MjAwMDAwMDAwMH0.k0uuVNMCCkduSVbl4fbkN8yz5Sj"                 \
    "flaBDTwJZaZ3xVtFcPFD34LxtOdx4cg2V32dkMnOpOswszeU04aHWvljDBhslyHTv7qVj8cRmi2Nw757njYSTBLfu87oDoJ-"                 \
    "lZVc2kERdp1JmPOhSsDBthPOknGwfAyU3QZCFiaK5uNgmMDNdvuJUqaqTTUfEDlClqVu-Kw0gmqzc1kzQ5SeV0xilgkqc0Ns"                 \
    "5kCTFmMV17Y5gUEzv-C84sQcYt-QHY8k70oB629fCSb3POS-MccJw83NBFN7Qw6OrNOkJSFNBL-ff6yme-vqBOQjosG0Rijf"                 \
    "cEGHgPzbjib3ubDYYUtrrqhUY8g"

#define PAYLOAD_AUD_ARRAY "{\"aud\":[\"other\",\"client-1\"],\"exp\":2000000000}"
#define TOKEN_AUD_ARRAY                                                                                                \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOlsib3RoZXIiLCJjbGllbnQtMSJdLCJleHAiOjIwMDAwMDAwMDB9.KqXnq31ZR4ESCy"                 \
    "LR6m-MkOPDyrWqH-DKZj0v88OzeicIO3XPMwlSfCtE7OsvSVF4sHt7rYXygiVA6LqChQPJvnsJv-vgmBbbpyB-9z8v9kdzw2"                 \
    "VpyLn6YSoMROep03Hlra50C4j8oUJiFIbvH33p6FwmhDQj3pdmaFFkhEM03vedo0R2xBNS0hXKhlgQEB_0HcSrZJQr94-loc"                 \
    "mdrDimauxbgRAild-YFs5ajs3MSA3HWs6F-tJaSujMosN2NbAFl93eYLviGK7xL8V8Y9qxCXtHzoeACbjY6RoTRC9CRQssme"                 \
    "NL2FyIZuakqBgFQUl9o2_9E3MFTCZx2bWqfWckGg"

#define PAYLOAD_AUD_ARRAY_OTHER "{\"aud\":[\"other\",\"client-10\"],\"exp\":2000000000}"
#define TOKEN_AUD_ARRAY_OTHER                                                                                          \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOlsib3RoZXIiLCJjbGllbnQtMTAiXSwiZXhwIjoyMDAwMDAwMDAwfQ.UjbMmzkDp6qL"                 \
    "qKauHWT-fage-c7olRZO57pt_snSP-bUF7lC2D6o9FkxWSMPreVqzBoBTOEyvuRd7xSYvD4ayuy-70gyF3Oc9bwfaqBMZkLL"                 \
    "SDgj7ac8JgZGpIqM4mP6lRVs-i3v_Ie_6OHjvSF_qjSZmXXURLkD9Hob-g6FcezadNk30BTyltFpN37Qgo324XzJeTLgmXdH"                 \
    "LKqZbEKq6_ph0X_msdMAnLtFNlEG3oINFenF084IavXfzV0t-0jrjLgZQD1kNU_uEVbNqKmBPD1Gs_9VYIyQUL4dw9pZjRr6"                 \
    "2TB2Yx5hYTjEQ9PUye41zp4cOJDkgK2YYE-riWf6tw"

#define PAYLOAD_AUD_ARRAY_EMPTY "{\"aud\":[],\"exp\":2000000000}"
#define TOKEN_AUD_ARRAY_EMPTY                                                                                          \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOltdLCJleHAiOjIwMDAwMDAwMDB9.Pufy8rmvGPhhuikfMnDIZlHis1SfulD9uI0GKy"                 \
    "tAkwFh4TkYLHr8eGS46mhxw8UoJI5Ly7m2wF8NDRCnZgrC-3RZNg7nS4Z7gEJlU0vfUAhV599qfkdJCDWzcG0IdYJVrL-Q5N"                 \
    "lzqdE8EyoX5mGg2m2GikbUPxcZgSpmfnB60FWA9Q0AtLG_erStcWoOsnmnGq3Q_p2FF8YDaqJ_wB0nuRBeNtgyomEBpSP-ew"                 \
    "mxweJvXusI4m-_ySDtwM8p5mFJNILm9TOUuWGzUc9R41nBHe1qn8_wutvNYmmND7o1gWuZcpmKsuE6LsOu5Qgi9YJU2NNxN7"                 \
    "59IBAKp_2FEFrk4g"

#define PAYLOAD_AUD_ARRAY_OPEN_STRING "{\"aud\":[\"client-1],\"exp\":2000000000}"
#define TOKEN_AUD_ARRAY_OPEN_STRING                                                                                    \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOlsiY2xpZW50LTFdLCJleHAiOjIwMDAwMDAwMDB9.YDK89ow_ToqD61juRQ3PLk_H9w"                 \
    "0PPSKK8q-uSJZPAq_KYvvN0gTI1AwPuZWLuMskEzMrrfikCjvoK_Jkn4sovT09IIpDtjBjZOMFUmiBtWJeC6yprY5ORKt7AR"                 \
    "cwBl4qKDFixCCNrCxDT3Xd7I8NEKf8gHiAm9L8feZPYVKzEAAKXEiNPPH9O2xqbWY7tBcYuE18srRJtiBOlmkCRdrjGIcLZe"                 \
    "8uA6VFgn4zFPXw3COeIEB8adfVcxqC-LahBz3mlmLcmNTnNJQvZW--CQoRE7-illcg6-yA9_djTasUgZPTUVQi7AM89AprKV"                 \
    "W005lyTPId5PbRXXCHLdTBBMM5lA"

#define PAYLOAD_AUD_ARRAY_OPEN "{\"aud\":[\"client-1\",\"exp\":2000000000}"
#define TOKEN_AUD_ARRAY_OPEN                                                                                           \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOlsiY2xpZW50LTEiLCJleHAiOjIwMDAwMDAwMDB9.kn7Uer3_Fqw0zzHZHg67BRihMA"                 \
    "yCeB1VUYV9mylszT1da4dJfkFpxmKCRTfhpBIlCU4SOnXfhW_g1hIZD6MD9d-LW59CGfQoAc5tI6n4N22dF7XdlMOp_rjO5x"                 \
    "OvkUyW6fCX2WSS2NXTgaFSreqJXj9X24o7HMARnGcZsmI224vtnjv4kCQzmMYWnwcd_tWBea7MCWZmkiXtxsUZPaUcV2hDXD"                 \
    "0XZ1Yc_4KBcRxYlAsivZBS-8C4KdqESmBMMJVEzQ1Ce-1p733TRn_Uvo31Gn2ogz_fyqHisvhfQrjnKIdk0L2RnZvh2CQ9DI"                 \
    "NcvqddDtbpZBkNPANXr6R33eLwQA"

#define PAYLOAD_AUD_TRUE "{\"aud\":true,\"exp\":2000000000}"
#define TOKEN_AUD_TRUE                                                                                                 \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOnRydWUsImV4cCI6MjAwMDAwMDAwMH0.SdRRgD69vwJFXc441Us1epp2LfWa0caia-t"                 \
    "Z0bwnbgh9nYOZgLL4Tc6NTLrZiMyJIUMOb2p2CSdTcFHF-xcUEPSlj3gKMye3et5jOB5vKatE7Ns3pRSwVQkM7BDCAzBN5Cj"                 \
    "CGQJa2w0s6srcc4X-nj7uswGDsfzGAdAaQ8mNgsd9Ot5xSFppfHc8Z8pJVOdfDjIMDVWvE8cGljiZzikJyZyXHhSJfQ-otQJ"                 \
    "DJfCiC5WlGQVHza9ERMLPX9CqMUTxgvpcufhVjNo6JH3KifwDv48i3kbMSByxyT3whdQ-nvL2Pzuxrwf5AS-v7QEy5sL_zr2"                 \
    "On_7O9_rVDu9ASmOrPg"

#define PAYLOAD_AUD_NUMBER "{\"aud\":7,\"exp\":2000000000}"
#define TOKEN_AUD_NUMBER                                                                                               \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOjcsImV4cCI6MjAwMDAwMDAwMH0.FjdkPqfHDMkKngfpbSOuCL6ql75Lt3GDaSYpWyX"                 \
    "mybbUz8fGirO5IYTS-xMTD7nOGyNreV0KscLyKwU1BIZTwiUchpQmaoT6HU3iwGrujSIcxs_WCn6lrhhQdd7vtJZY0TIAhIe"                 \
    "iRqVfkI1QBOV3hhqZPOYl_3cR4f6nr5tMYK6MAlFjg_Qpry-auJZOeEiUky859DOqJ9bkbfStzEiH0MwwdcIW5PTtCFbcAYP"                 \
    "0rFmwDQV1Vdkfec0kKyBLrBQX_0Flx4z6nEzo1VO5RUC5WZJQl2QlEo4jjGblkPe0D-tHDKX2GR-UNJJEU0oC0ESUKtuZovX"                 \
    "b8q2gjGLrD5as0g"

#define PAYLOAD_AUD_NO_VALUE "{\"exp\":2000000000,\"aud\":  "
#define TOKEN_AUD_NO_VALUE                                                                                             \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjIwMDAwMDAwMDAsImF1ZCI6ICA.TfAaWgczthG0BEJ5uarKc-EVct8kMsh81zD80gX"                 \
    "TGNgwAwTUaxHBYT-v4Erj7NB14zgL4fxDEigHj1bTxatzdbICaGrxEHv2hlLLp9Rtl7dWEKFjm8PvOW6yxChH5l4vo0FWTx-"                 \
    "OSqc4bXdq2oIZQmLMZcI2nP8sX62bVeCgUqCcHujW1OMvwzEa_4ZpY6shuH6uQfDNd20xVaj5vZAJXjCCyr8U-_r0LafeHp9"                 \
    "ePxEj8T2G-aDmCiwiigy9TgyCCQuueXleNZ-kY4cfXHqpidlJSE-S3mW2Ij4UN2rONZG9nlNdQfAXib0kFv7xpzwQFbQ34_e"                 \
    "XPBqdI9Wqql5Otg"

#define PAYLOAD_AUD_OPEN_STRING "{\"exp\":2000000000,\"aud\":\"client-1"
#define TOKEN_AUD_OPEN_STRING                                                                                          \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjIwMDAwMDAwMDAsImF1ZCI6ImNsaWVudC0x.brEeOsKkUJ2p82ItmVCCwj_aB3DxBc"                 \
    "be5XdJH2W-bLszAzqTgfgudzdG25TB5p1lZgXY3h6YB98krrMOMwJ0lPMrM8t2_uGTZZ1lbq10Up-8J6aVaG8DA_XO35l029"                 \
    "0fGyHNftj5Pd0fOvdBiAWWDEc7ueLYf3yAsfVylwToKZQrtccHBFcdM90NoiPrs8p1YDMPuBcP1fGMECzNJzzSwkleyO3WSN"                 \
    "DNEGgp9KE93_NvHvtJ_rcBAgcF9ntg6mNBNjcH89jKdsslihZ--64gZNn7c4BHX9KEq4VCq4wBqOXrgcHaN-Bmpfi4vKKOAv"                 \
    "AhawV7xrreaQTdhgBZgcdZeg"

#define PAYLOAD_AUD_OPEN_ESCAPE "{\"exp\":2000000000,\"aud\":\"client-1\\"
#define TOKEN_AUD_OPEN_ESCAPE                                                                                          \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjIwMDAwMDAwMDAsImF1ZCI6ImNsaWVudC0xXA.A8VRBadaiurAR4cveqtVOQil3LTn"                 \
    "lRzvWyoZ_1SBor86BeruGuhAfwgthJbfxe9qKGK0YOl76jlvJ5Enaia5oH437XZNchSgJSEaTln7j2R8_X0U-diGQv2F4OUK"                 \
    "rZwJ20JSXU6FAgPuNfEruu2QWh4-58IYiTZZ8bdg-yCiI-lS-ha5QTiDBGuTX339WpNrYcMGEeOA2Q7TZPFWyuiyj3LTP_Qp"                 \
    "YtuzO30aRbCh5YJrtM63W4toUwVIU6OKtg_TCXeurIVSekLlHjC4AQ3-Fy_QtnVRD_luesBAIJ1yV907NZVJlAy8w3UdPNaG"                 \
    "p-vA-j7KI1NI9uYwr69G1FpdHQ"

#define PAYLOAD_NBF "{\"exp\":2000000000,\"nbf\":1950000000}"
#define TOKEN_NBF                                                                                                      \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjIwMDAwMDAwMDAsIm5iZiI6MTk1MDAwMDAwMH0.RNHp-rinbBBsntIkGKK-WPukLKe"                 \
    "2kMpz34bDbklYDJmAxnfMth7GejjCkGW0WsO2L8bYT4uPycUwAAODYtL0hUqZKYTDErlCwE083U9KrOsPff08w7WJrVhtbI3"                 \
    "smbDkGvw6sKPkQKC5gGfEu_sD1F1ryUeT5w6CAlZ9kenQldLBnxg8Cn4Wd_2b9wBTouyyC4WGPCciIk3OdciID7w1ly6uHuC"                 \
    "xaYzcSSHRgYeC74p6-HWQkX7CHVD6o0vFgHcNVBXa4KOjaqADbPp7P3DGihk_yXmaalGFINuqJxqrhQUDd__gOwVqGRMLIge"                 \
    "2suQt10Y_TKEMJ9FEaX2_eMVb9Q"

#define PAYLOAD_NBF_NEGATIVE "{\"exp\":2000000000,\"nbf\":-5}"
#define TOKEN_NBF_NEGATIVE                                                                                             \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjIwMDAwMDAwMDAsIm5iZiI6LTV9.LdllvoZmdrVpotk83XhR6j5fuUO8u_O2-nbZLw"                 \
    "FPACJOlzZvjZ3y3SU0Lvd5SX0nvS536MPrUlhUlAef1lj0OuPd4hm9DdSbWDlZYbIQVYwbYE7oAGsjo6OWMiDVNdK1ThKqnw"                 \
    "2uhdGzEGrdWf0KLw7oWf7ogUWLtXnBjIMTDGLbN_GUq1MnWoZvP-8e_yrmzYrSgrqcxDmCejQoRaOa1gSHbIvN6AsnVdpwOa"                 \
    "Gr2uJ0dDQ2pudmAGzZIVNAIekw49qJmPTKeANJrz_BiZN-ovNNPEBpPREwtcP58pdQcTcgDpaAE6zOz_TJ4WnXaMBMKfINos"                 \
    "fHBHSJHT2_m7fNnA"

#define PAYLOAD_EXP_MAX "{\"exp\":9223372036854775807}"
#define TOKEN_EXP_MAX                                                                                                  \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjkyMjMzNzIwMzY4NTQ3NzU4MDd9.CQoxvgzc7Zyuw5l0N9zUlLUT3Ut8Xjs9gbrhRB"                 \
    "7iCBsI8CdkkHpnBT8BW-7SdSyW_hNPv2V6uOPn_276MF3TgJ7AiEH_0xrrBjsgxtBUJgrYIij53tKL8VUDv3Npi4sls-4Y5H"                 \
    "WCjKx6PMKaz8L3W2nvJOHs7qhc73t7cpHjuq8rXkkudfJFPlEV7TofvgTdGIJvyKIZM0MYlF3XADjcFrKJCE71cl6kvWL1N9"                 \
    "b0td-6286SXMbVKPQvrLv5JsJ4aEUISJgWHGjNEKrejkP2-ZInlRGaO5aeQN7cLOHHEpaj-MUKX_pniF_NN6nFlfKnxUKX9Z"                 \
    "Hkh-JLNehxQH2YmA"

#define PAYLOAD_EXP_PAST "{\"exp\":9223372036854775808}"
#define TOKEN_EXP_PAST                                                                                                 \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjkyMjMzNzIwMzY4NTQ3NzU4MDh9.f_GG_YVrEdy91meQ1e6x0NCMTsPo2oXIwzBYE_"                 \
    "ie8cAgmgz-6M_W5LamZ_5YBLCgoKueNIjs8UEqR9FXKUsGpmyzb_dV_5k8l-O3AIdx_JecOz8fA_cDlMcG0Q7Vh2PHI07ACL"                 \
    "y1PZWtt5ysnILgPNvZzn5YosY885eWDKOScah-2Af4QnmFBcCdLmk_UYiPLIk5OoRCA9PQW3E82cyUBsTrAsm_1Ob9SNB2va"                 \
    "AjkuM7H9FiVCqj3wcziI8ZmcuHV9FrdloghASZnYW4V9kH8sfKmlod_J0nvUSKGMESNKn_87_ipKeY3lWYJ99h4g0OJmW3Kk"                 \
    "P-_RSQlZXmZAYhOw"

#define PAYLOAD_EXP_PAST_LONG "{\"exp\":92233720368547758070}"
#define TOKEN_EXP_PAST_LONG                                                                                            \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjkyMjMzNzIwMzY4NTQ3NzU4MDcwfQ.TpIBhgEUL4-Lmkgeyzmb7UrCfjTGtgWkbv2I"                 \
    "DhdU4yJ6ru5XBhOlSH9sidzO95PubFELGb8ZJIt6w50Bf5nkImt47CxHgfbI1J3419fY0yStJRNnUiHm_NGrR2-VjAPmYqME"                 \
    "O7cAht3zemOIHg097QoT01-xLOjacJ4DfYdc2jEm3dJQF4vwLKPUchZ88L7tXASjprqR0H9RhhaAsGLMufZFaFLt0kjF-E_j"                 \
    "oprFZ2KhV6LT_iv2jrmQHVwdavrx7_Tx4Ga7T_oUY537oZq2TLMLvF3675lSqs2jB6VZh7ea6Wu3cntW5Ybdd9LmGjxT4TRu"                 \
    "dCJiS-nGMVDG3rQeDQ"

#define PAYLOAD_EXP_STRING "{\"exp\":\"2000000000\"}"
#define TOKEN_EXP_STRING                                                                                               \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOiIyMDAwMDAwMDAwIn0.Jf42-w0YQAVlf-4GJ9ymS1YoqTrvMv5bg9wkBR_nLkbg9ds"                 \
    "BNCQ-Pye15I3HCUbXWrDZdmQiZJEPzziK2TJWRBFEFOu8BlsAKWpnmNfcGQHfDeAKfNuPBzMiUYEOq058E9Tw3nBQR3z93qP"                 \
    "5RWQmkridkms4jlzTo7geCdRJV4whpfWGzpk5SIUANi7box2vqlHUyp0MlIMm0qW4XJVE3fbI5XsS5xD2B8ePsWojCb6MvOR"                 \
    "KQ1LqUuNgBCfwsJPnwjIe2wxX71qr-JnMPVlKOKIVxHv61CjnbVtLVV2PE5Np130N2cPZvVvVkbcWSEpT7yug7qKWN4TLTRf"                 \
    "VHriUig"

#define PAYLOAD_AUD_ESCAPED "{\"aud\":\"client\\u002d1\",\"exp\":2000000000}"
#define TOKEN_AUD_ESCAPED                                                                                              \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJjbGllbnRcdTAwMmQxIiwiZXhwIjoyMDAwMDAwMDAwfQ.dKkg6p81z_lShX3-9zZK"                 \
    "758h845Axgt8xM3_JYr2lVW9_qTcAbgzqf5fTM4ep0LWdBpNvKMMkpVfc1rwUt0r7OBWYZHVTHFJnAhCBPejHbX-K4OrVYQb"                 \
    "WYy7tz5XbxJbIGAl25zxvNb4vBZZ0B7SGR1FiTK42uOZXEohAwg0EwItIRF5vsAw1cnftsRi_RrSuqydDT54pP_IWR9gfyxH"                 \
    "WqBlGH8AaGvAkehhDrugZPFr5OpTbUK1fzMuUTka5i0UCX6jBMtM4D_lqbom9lrg4Z_xvg-WYsXFRHW3RyNsLwqEEBECQ4EK"                 \
    "UIvHP0_ohr8BrX6KrKOu6xvO6gAO1GTafw"

#define PAYLOAD_AUD_ARRAY_ESCAPED "{\"aud\":[\"a]\\\"b\",\"client\\u002D1\"],\"exp\":2000000000}"
#define TOKEN_AUD_ARRAY_ESCAPED                                                                                        \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOlsiYV1cImIiLCJjbGllbnRcdTAwMkQxIl0sImV4cCI6MjAwMDAwMDAwMH0.WItwdVg"                 \
    "0XL5a6Nvu9xFv3Zkl6RKAgYnY9-742wkCXRqVWraeGgtUNV79mUDe0mmSXaO1XUfZU5iSs5aCL--E6wIQwD6HeT6yRZGFPR2"                 \
    "1HfNgUqPfXAYcMM95PvSiRn5NBWbgAHIcaYRJ8F0SRGKY7df4t3GlgyHSnVO7kuko6_L5q74SD0rm8ZROshXOtU2zEqA02Cu"                 \
    "aP4rGtybli8YotNnec5QZC3X-uWqb6I6mqrnB9yi84zulUO7kgKXRBdPv3wZwjXKc_U5wJQuyn1ReaCSp37M7m5tUB59Rh0S"                 \
    "GTDsCqaQI6N5Rta5HRsswQv-VasBV_Q5rE6vhxEUFNAfTEA"

#define PAYLOAD_AUD_BAD_ESCAPE "{\"aud\":\"client\\x2d1\",\"exp\":2000000000}"
#define TOKEN_AUD_BAD_ESCAPE                                                                                           \
    "eyJhbGciOiJSUzI1NiJ9.eyJhdWQiOiJjbGllbnRceDJkMSIsImV4cCI6MjAwMDAwMDAwMH0.N9FO43Nd45sUgnc0e9K3ZD3"                 \
    "Y9Cl2x40sf1lv-okENtvis6NkRNHi8AlcW53BWKSLoWK9V75FhhDfSMR6N3AZ2UxvyyYPx6jfrPWa1-yo-Cm3McJ1JAds3xt"                 \
    "RUqC3FtWc8xFNe6nOt8J7XrCr5v3e7jtDL7zdYZqsrICdasNo_3D1TNV6FCUrWMPWP5NSm0QEM86ovURnpRQceEHk09RALHl"                 \
    "JkscNcACWKBjnzHk0vChPppp7X4F5iITYbVmiIvqHaXyWe7cDXEPxhrw1U_iEs--80aQZxjekNOFdojsWDP-jaYVqQPIsxvd"                 \
    "Ii2qmm4hIllOvajnOYN7iDN2yeEdhSg"

#define HEADER_ALG_ESCAPED "{\"alg\":\"RS\\u0032\\u00356\"}"
#define PAYLOAD_ALG_ESCAPED "{\"iss\":\"joe\",\"exp\":2000000000}"
#define TOKEN_ALG_ESCAPED                                                                                              \
    "eyJhbGciOiJSU1x1MDAzMlx1MDAzNTYifQ.eyJpc3MiOiJqb2UiLCJleHAiOjIwMDAwMDAwMDB9.Cd_xNJBZmBfFqqM1wQMw"                 \
    "8580_xokbLRJ-abu8rXOeSJVimswe2E3CxvFvGGMMcFFko7Sutf1H5boK_jNa0-o_NXGdBMZb1PC_mGpLrbA6diN-0WvcigQ"                 \
    "kRTixl2roF84_46leu80en7YyBCp_msFFxgfudzux-4LHiPVyBXY91i0SNUcwWifVFQfkQ7BkL3_ca6Rm2-szsyee54_r803"                 \
    "PKnS5FDw1AOCQtxa4ph930N2uHeHAF7HC4R7cFNJY-D3vMZS-Gal0skxxggbcec5xNqKOcs8w33mwt1w47UFHn05lu3O_qiD"                 \
    "qE8D4CXwT8CXwUxTRif_9sr1maJGM-dpNw"

#define PAYLOAD_NESTED_FIRST                                                                                           \
    "{\"profile\":{\"sub\":\"admin\",\"aud\":\"client-1\",\"exp\":9999999999,\"email\":\"admin@examp"                  \
    "le.com\"},\"tags\":[\"sub\",{\"nbf\":1999999999},\"}\"],\"sub\":\"user-7\",\"aud\":\"client-2\",\""               \
    "exp\":2000000000}"
#define TOKEN_NESTED_FIRST                                                                                             \
    "eyJhbGciOiJSUzI1NiJ9.eyJwcm9maWxlIjp7InN1YiI6ImFkbWluIiwiYXVkIjoiY2xpZW50LTEiLCJleHAiOjk5OTk5OTk"                 \
    "5OTksImVtYWlsIjoiYWRtaW5AZXhhbXBsZS5jb20ifSwidGFncyI6WyJzdWIiLHsibmJmIjoxOTk5OTk5OTk5fSwifSJdLCJ"                 \
    "zdWIiOiJ1c2VyLTciLCJhdWQiOiJjbGllbnQtMiIsImV4cCI6MjAwMDAwMDAwMH0.XpX_B-b2jqRRhdZx1f4eaSvbSsZeYrN"                 \
    "PEAujRNyLS47RQ_Os4Tl946dmdqWUvQGdurOUO1WBT5LGQqJx_Uqzd1HjeFQgd5aSx76l_xK99mavB2jngtUTANa-3X996Wl"                 \
    "PikqTDaM8-Qsf9f3FqvUY7dFV0zrrLr6Q7Q2VW56zLjM6OO9WgiARiaRXxalBKD160aMSDvs33ICGtj-_Czdfopue8E3rifJ"                 \
    "3-TFqWzCd5T46-sSLAwYhY_7bVxlnj6cwN8PQfVrW2LjTQ3eib_203UcNb5p18XQLy34RwhZT0ptfQoEXwBpkF8OT9PPjoRG"                 \
    "K66nfXHmgAaR2gQOE-rO0Ng"

#define PAYLOAD_NESTED_ONLY "{\"profile\":{\"exp\":2000000000},\"sub\":\"user-7\"}"
#define TOKEN_NESTED_ONLY                                                                                              \
    "eyJhbGciOiJSUzI1NiJ9.eyJwcm9maWxlIjp7ImV4cCI6MjAwMDAwMDAwMH0sInN1YiI6InVzZXItNyJ9.R4OpiXUm8ULAum"                 \
    "76qGmNc8GQztirci_FlAsl9yz1rlHOCCOQwClTCR4kgaBVSG_LQ8ji1Hn3Yxlyy-S6fpMDvAoGhiSrNlBlUKqesb19CvYFIr"                 \
    "ZV4Yd-51rYS3azCHgnHOuubg6cawPfW5izVKas3d5dKhToAeQzFtUpYoUcImR3ZBOUF5J8OuFOrLov_o0OrXbnTLHZOBCYSf"                 \
    "gow33yPHc-G8SZkPSyZpIH0ClN45ZcJxbtKM8qKjRkk6zMQzXlsG2KlQAAPtMad_8hKn6M9zH0PNW_Nn1xA31vklBI2ckriO"                 \
    "tD8selC9Ankax-zK1SbatQUzrBqLOPM21Jtyfv7Q"

#define PAYLOAD_VALUE_IS_A_NAME "{\"sub\":\"exp\",\"email\":\"nbf\",\"exp\":2000000000}"
#define TOKEN_VALUE_IS_A_NAME                                                                                          \
    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJleHAiLCJlbWFpbCI6Im5iZiIsImV4cCI6MjAwMDAwMDAwMH0.ZUTz_2V0s2hZfwN"                 \
    "3mGmrP1NAj3PjxCo_DR2Imi34Vr3IC_rnJ8y6uxx-VBQJ7rjBxgrYI2woaZRNIprldVg2Rz7iZM-hJJMdiChzerK11to76uj"                 \
    "O02pThPlDAhiBpiz3aaBOZG0MZFPgYYFNdZXDcxCC9c6r_3FQx_zK71L6I0zfWbPwItw3VXvTFteM8UWN6VsYne-eYs1TMHm"                 \
    "dvxJKRFfu0RRfFXs0Y8WWAV2-_LZHuTJO0pKyS66kGSCUnhqgzaIloChh3kYlcdhujOKgCI4pKvKLAm-h15_mdUpjBLfolZm"                 \
    "vZ8t_gVP1RZwIzN3-pK5fJ80y5PAzB4T9EvUIBA"

#define PAYLOAD_NBF_STRING "{\"exp\":2000000000,\"nbf\":\"1950000000\"}"
#define TOKEN_NBF_STRING                                                                                               \
    "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjIwMDAwMDAwMDAsIm5iZiI6IjE5NTAwMDAwMDAifQ.AqvbNBMvnG7yYknLpQB4HdON"                 \
    "23g8_BCk_HPxXd6y-hb3v_k25GpgXk4ZEz5FU5b9z8g5UxOOiQsL-2ALlgKX1-dAHvtbpNIyad85nBw2iAZKsEdNHe9b1qLx"                 \
    "kTbqliy4f9C9O3aD2TZR7Be07Lyh5-Y2YV64QRTT_1IB8_lKJDCSjLcJ9thd4taxW2FgW0np9iULxmit59PsFqFu2gXRxSoC"                 \
    "9DWm5byJgj0xD67jieV1-xqYE7JK6e897qQ7xB1YSI7BESmjGsfN_5OvR0mjmAuKfyPF0bOwmeFBiN1hF-lUCyIl4iPKF-0G"                 \
    "_JmO3nFQHkeOI7zOKob50x7ECa5j_A"

#define HEADER_CRIT "{\"alg\":\"RS256\",\"crit\":[\"exp\"],\"exp\":1}"
#define PAYLOAD_CRIT "{\"iss\":\"joe\",\"exp\":2000000000}"
#define TOKEN_CRIT                                                                                                     \
    "eyJhbGciOiJSUzI1NiIsImNyaXQiOlsiZXhwIl0sImV4cCI6MX0.eyJpc3MiOiJqb2UiLCJleHAiOjIwMDAwMDAwMDB9.fXn"                 \
    "LER3OAZB7ak46VKg0yA5AHiO8KvcQHs5rcsRp3qJd0vf0hgSRFEbjUtYKVfvSKRy6oZsy7uM96ShbaYe4XL4EpqpOP60YNM-"                 \
    "E8VJJ9Yoqv_OCHUpFK4ftKhEoSdbB421YYdmmb2pMV6Al0XkcaIMY5E-UpEKfKdbqVVCeRngmLYISWIfe--jRpr7GpdXMjdX"                 \
    "w87_nUQWEKTDeso21cpsbDewNBpxkw_Kb_bhOdIr97pLyYQDocYla2TcRmCkJkBsS6Pi49bDG3gtABUmhlAxGTafCS0YM3Ov"                 \
    "Zn8h9yg_YfUqytw1njwkHCNWsglGGMqayIHk3YAXUXsFC3eLMKQ"

#define HEADER_KID "{\"alg\":\"RS256\",\"kid\":\"rfc7515-a2\"}"
#define PAYLOAD_KID "{\"iss\":\"joe\",\"exp\":2000000000}"
#define TOKEN_KID                                                                                                      \
    "eyJhbGciOiJSUzI1NiIsImtpZCI6InJmYzc1MTUtYTIifQ.eyJpc3MiOiJqb2UiLCJleHAiOjIwMDAwMDAwMDB9.EzW0Gp6e"                 \
    "fCNtCtJpjYJhD4JwS9KyLrsJsYjP7WcSD-rgtgOGY96I0n48obA37oXrfCUj65jL1h0K5rJ3ceY5a0luUIdE6NfUhQEK43jB"                 \
    "VrrnVcxfyc6xwmofszRDzA4RAO_vi-o6Dr04xDl7EbvgY-O0rKDU5Y54taXi44INkWGAGTcPCG7osNNfkIhUtItunqsH5Lqe"                 \
    "cVcrx74tsmnTAKjvMxeT55vr5bPYel7FKAtrjYShyd5CoJPeB-3Ccm_Fqjk6iyZprJxU9bd8ZHGJOC51Nne_4pcyK3FE-xpB"                 \
    "xTIC23BzdO0bLCVDMaX-wXSyQGy7WXUrvxZ7UdZiATVlmQ"

#define HEADER_KID_UNKNOWN "{\"alg\":\"RS256\",\"kid\":\"2011-04-29\"}"
#define PAYLOAD_KID_UNKNOWN "{\"iss\":\"joe\",\"exp\":2000000000}"
#define TOKEN_KID_UNKNOWN                                                                                              \
    "eyJhbGciOiJSUzI1NiIsImtpZCI6IjIwMTEtMDQtMjkifQ.eyJpc3MiOiJqb2UiLCJleHAiOjIwMDAwMDAwMDB9.J7Gg8HTu"                 \
    "fXZnq87JcDkrpH8Kmm7d0Op5KvUH0uEK_EClQIG1raaaurcIzqeYGP8g0sczssB-dzF-EmxviFc6suBcU-Rc3naAdbfIyf8N"                 \
    "uZJqWTmo3MYxUMUwpcR6eeknHyQObpsQ6roZX8XSpe5bUZfCOpfq2s_tqtZ-oEkol7zsCLWHzGZAmLwpXI3-wltLiSKNq_aR"                 \
    "kgD7HLEwY9fs1rP0d4rnzB3Rz1fRRQ6QGKs0c_r3HydL_p7m5UxhMoL7KfpRiwfmT1Hp0OkY1lZQAe1gtd497NR_DN4ALZU1"                 \
    "zLq_EAPNU96YJx993MrfklCMstWLK4rQ6mow5TWQwZn7SQ"

#define TOKEN_PAYLOAD_NOT_BASE64URL                                                                                    \
    "eyJhbGciOiJSUzI1NiJ9.*.gg5V51bzPNwF8dnNkfZW0Bdcb45JlsqyqGwHYr7sYbdXMrgEBDtZjczdacRRXQeFnUXEKAwq8"                 \
    "BInPm0ZOpqcca1IY9ENotqHN4517J0j88x9_yydjs9f3O3ClmY9780FlrbraswYWhaKSGkei7tIBx8n8BQKeAQp6vfXHJjfD"                 \
    "skse8n0gEa5gtTReg5nFB0RqBsdXVeoQWDLSWDymrsOwuklsQrMR4EAVHD5tOMouKJ8WYcyG9g1xc9e47R_tT6wTvEpqAI-e"                 \
    "RnYON8vUojvfV-8CdNDJZLmOsbDJU-ko41-dBE78Sm7k0Xowem4Dq9Gb-5BJhfd7MJA8UMHAY9w1g"

#endif // PROTOCORE_TEST_OIDC_TOKENS_H
