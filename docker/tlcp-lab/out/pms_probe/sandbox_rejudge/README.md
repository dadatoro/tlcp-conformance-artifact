# 沙箱重判（2026-11-02）

lab 里的 judge 因解释器级内存损坏崩了 10 组（异常内容无逻辑：tuple<int、range_iterator not callable 等）。
本目录是在沙箱里用同一批 pcap/keylog 重判的 35 组，服务端私钥用 ../senc.key（GmSSL 自建 PKI，不做第二条来源）。
lab 判成功的 25 组与本目录逐条流（client_random, outcome, alert）全部一致；gate.json 以本目录为准。
