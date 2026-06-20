#pragma once
#include <array>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <iostream>
#include <map>
#include <queue>
#include <regex>
#include <string>
#include <thread>
#include <vector>
#include "XorString.h"
#include "Log.h"
#ifdef _WIN32
#include <WS2tcpip.h>
#include <Windows.h>
#include <winsock2.h>
#pragma comment(lib, "ws2_32.lib")
#include <bcrypt.h> //rand
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif // WIN32
#ifndef SION_DISABLE_SSL
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "Bcrypt.lib") //rand
//OpenSSL
#pragma comment(lib, "libssl_static.lib")
#pragma comment(lib, "libcrypto_static.lib")
#endif // !SION_DISABLE_SSL
namespace sion
{
    class Request;
    class Response;

    class Error : public std::exception
    {
        std::string msg;

    public:
        Error() {}
        Error(std::string msg) : msg(msg) {}
        ~Error() {}
        const char* what() const noexcept { return msg.c_str(); }
    };

    class AsyncAwaitTimeout : public Error
    {
    public:
        AsyncAwaitTimeout(std::string msg = _XOR_("await timeout")) : Error(msg) {}
    };

    class PeerConnectionClose : public Error
    {
    public:
        PeerConnectionClose(std::string msg = _XOR_("对方关闭了连接")) : Error(msg) {}
    };

    class String : public std::string
    {
    public:
        String() {};
        ~String() {};
        template <class T> String(T&& arg) : std::string(std::forward<T>(arg)) {}

        String(int arg) : std::string(std::to_string(arg)) {}

        String(unsigned long arg) : std::string(std::to_string(arg)) {}

        String(double arg) : std::string(std::to_string(arg)) {}

        String(bool arg) { (*this) = arg ? _XOR_("true") : _XOR_("false"); }

        String(char arg)
        {
            (*this) = " ";
            (*this)[0] = arg;
        }

        // 使用字符串分割
        // flag 分割标志,返回的字符串向量会剔除,flag不要用char，会重载不明确
        // num 分割次数，默认-1即分割到结束，例num=1,返回开头到flag,flag到结束size=2的字符串向量
        // skip_empty 跳过空字符串，即不压入length==0的字符串
        std::vector<String> Split(String flag, int num = -1, bool skip_empty = true) const
        {
            std::vector<String> data_set;
            auto push_data = [&](String line) {
                if (line.length() != 0 || !skip_empty)
                {
                    data_set.push_back(line);
                }
                };
            auto pos = FindAll(flag, num);
            if (pos.size() == 0)
            {
                return std::vector<String>({ *this });
            }
            for (auto i = 0; i < static_cast<int>(pos.size()) + 1; i++)
            {
                if (data_set.size() == num && static_cast<int>(pos.size()) > num && num != -1)
                { // 满足数量直接截到结束
                    push_data(substr(pos[data_set.size()] + flag.size()));
                    break;
                }
                if (i == 0)
                { // 第一个数的位置不是0的话补上
                    push_data(substr(0, pos[0]));
                }
                else if (i != pos.size())
                {
                    int left = pos[i - 1] + static_cast<int>(flag.length());
                    int right = pos[i] - left;
                    push_data(substr(left, right));
                }
                else
                { // 最后一个标志到结束
                    push_data(substr(*(--pos.end()) + flag.size()));
                }
            }
            return data_set;
        }
        // 清除前后的字符
        // target 需要清除的字符默认空格
        String Trim(String empty_set = _XOR_(" \n\r")) const
        {
            int len = static_cast<int>(length());
            int left = 0;
            while (left < len && IncludeSym(empty_set, (*this)[left]))
            {
                left++;
            }
            if (left >= len)
            {
                return *this;
            }
            int right = len - 1;
            while (right > 0 && IncludeSym(empty_set, (*this)[right]))
            {
                right--;
            }
            return substr(left, right - left + 1);
        }

        String ToLowerCase()
        {
            String s = *this;
            std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); });
            return s;
        }

        String ToUpperCase()
        {
            String s = *this;
            std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::toupper(c); });
            return s;
        }

        static bool IncludeSym(String syms, char sym)
        {
            for (auto i : syms)
            {
                if (i == sym)
                {
                    return true;
                }
            }
            return false;
        }

        // 包含字母
        bool HasLetter()
        {
            for (auto& x : *this)
            {
                if ((x >= _XORC_('a') && x <= _XORC_('z')) || (x >= _XORC_('A') && x <= _XORC_('Z')))
                {
                    return true;
                }
            }
            return false;
        }

        // 返回搜索到的所有位置
        // flag 定位标志
        // num 搜索数量，默认直到结束
        std::vector<int> FindAll(String flag, int num = -1) const
        {
            std::vector<int> result;
            auto pos = find(flag);
            auto flag_offset = flag.length() == 0 ? 1 : flag.length();
            while (pos != -1 && result.size() != num)
            {
                result.push_back(static_cast<int>(pos));
                pos = find(flag, *(--result.end()) + flag_offset);
            }
            return result;
        }

        // 字符串替换
        // oldStr 被替换的字符串
        // newStr 新换上的字符串
        // count 替换次数，默认1，大于0时替换到足够次数或找不到旧字符串为止，小于0时替换到结束
        String& Replace(String old_str, String new_str, int count = 1)
        {
            if (count == 0)
            {
                return *this;
            }
            auto pos = find(old_str);
            if (pos == std::string::npos)
            {
                return *this;
            }
            replace(pos, old_str.length(), new_str);
            return Replace(old_str, new_str, count < 0 ? -1 : count - 1);
        }
    };

    template <typename ExceptionType = Error> void Throw(String msg = "") { throw ExceptionType(msg); }

    template <typename ExceptionType = Error>
    void check(
        bool condition, String msg = "", std::function<void()> recycle = [] {})
    {
        if (!condition)
        {
            recycle();
            Throw<ExceptionType>(msg);
        }
    }
    using Socket = int;


    // DNS header struct
#pragma pack(push, 1)
    struct DNS_HEADER {
        uint16_t id;       // identification number
        uint16_t flags;    // flags
        uint16_t q_count;  // number of questions
        uint16_t ans_count;// number of answers
        uint16_t auth_count;
        uint16_t add_count;
    };
#pragma pack(pop)

    // DNS question footer
#pragma pack(push, 1)
    struct QUESTION {
        uint16_t qtype;
        uint16_t qclass;
    };
#pragma pack(pop)

    // DNS resource record (partial for A records)
#pragma pack(push, 1)
    struct R_DATA {
        uint16_t type;
        uint16_t _class;
        uint32_t ttl;
        uint16_t data_len;
    };
#pragma pack(pop)

    // Helper to change "example.com" -> DNS format "\7example\3com\0"
    static std::vector<uint8_t> hostnameToDnsFormat(const std::string& hostname) {
        std::vector<uint8_t> buf;
        size_t start = 0, end;
        while ((end = hostname.find('.', start)) != std::string::npos) {
            buf.push_back(static_cast<uint8_t>(end - start));
            for (size_t i = start; i < end; i++) buf.push_back(hostname[i]);
            start = end + 1;
        }
        buf.push_back(static_cast<uint8_t>(hostname.size() - start));
        for (size_t i = start; i < hostname.size(); i++) buf.push_back(hostname[i]);
        buf.push_back(0); // end of string
        return buf;
    }

    struct addrinfo* resolveHostnameRaw(const std::string& hostname, const std::string& dns_server = _XOR_("8.8.8.8"), const std::string& port = _XOR_("443")) {
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
            Log(false, _XOR_("Failed WSAStartup error: %d"), GetLastError());
            return nullptr;
        }

        SOCKET sock;

        int attempts = 1000;
        while (attempts-- > 0) {
            sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (sock != INVALID_SOCKET) break;
            Sleep(1000);
        }

        if (sock == INVALID_SOCKET) {
            WSACleanup();
            Log(false, _XOR_("WSACleanup failed"));
            return nullptr;
        }

        Log(false, _XOR_("DNS Resolving\n"));
        sockaddr_in dest;
        dest.sin_family = AF_INET;
        dest.sin_port = htons(53);
        inet_pton(AF_INET, dns_server.c_str(), &dest.sin_addr);
        // Construct DNS query
        DNS_HEADER dnsHeader{};
        dnsHeader.id = htons(static_cast<uint16_t>(rand()));
        dnsHeader.flags = htons(0x0100); // recursion desired
        dnsHeader.q_count = htons(1);

        std::vector<uint8_t> packet(sizeof(DNS_HEADER));
        memcpy(packet.data(), &dnsHeader, sizeof(DNS_HEADER));

        auto qname = hostnameToDnsFormat(hostname);
        packet.insert(packet.end(), qname.begin(), qname.end());

        QUESTION qinfo{};
        qinfo.qtype = htons(1);   // A record
        qinfo.qclass = htons(1);  // IN
        packet.insert(packet.end(), reinterpret_cast<uint8_t*>(&qinfo), reinterpret_cast<uint8_t*>(&qinfo) + sizeof(QUESTION));

        // Send packet
        sendto(sock, reinterpret_cast<const char*>(packet.data()), (int)packet.size(), 0, (sockaddr*)&dest, sizeof(dest));
        Log(false, _XOR_("DNS Resolving Sendto\n"));

        // Receive response
        char buf[512];
        int len = recv(sock, buf, sizeof(buf), 0);
        Log(false, _XOR_("DNS Resolving recv len:%d\n"), len);
        closesocket(sock);
        WSACleanup();

        if (len < sizeof(DNS_HEADER)) return nullptr;

        DNS_HEADER* respHeader = (DNS_HEADER*)buf;
        uint8_t* reader = (uint8_t*)(buf + sizeof(DNS_HEADER));

        // skip question
        while (*reader != 0) reader++;
        reader += 1 + sizeof(QUESTION);

        // Answers
        addrinfo* head = nullptr;
        addrinfo* prev = nullptr;
        int ansCount = ntohs(respHeader->ans_count);

        for (int i = 0; i < ansCount; i++) {
            // skip name (could be compression)
            if ((*reader & 0xC0) == 0xC0) {
                reader += 2;
            }
            else {
                while (*reader != 0) reader++;
                reader++;
            }

            R_DATA* rec = (R_DATA*)reader;
            reader += sizeof(R_DATA);

            if (ntohs(rec->type) == 1 && ntohs(rec->_class) == 1 && ntohs(rec->data_len) == 4) {
                sockaddr_in* addr = new sockaddr_in;
                memset(addr, 0, sizeof(sockaddr_in));
                addr->sin_family = AF_INET;
                addr->sin_port = htons(std::stoi(port));
                memcpy(&addr->sin_addr, reader, 4);

                addrinfo* ai = new addrinfo;
                memset(ai, 0, sizeof(addrinfo));
                ai->ai_family = AF_INET;
                ai->ai_socktype = SOCK_STREAM;
                ai->ai_protocol = IPPROTO_TCP;
                ai->ai_addrlen = sizeof(sockaddr_in);
                ai->ai_addr = (sockaddr*)addr;

                if (!head) head = ai;
                else prev->ai_next = ai;
                prev = ai;
            }
            reader += ntohs(rec->data_len);
        }

        return head;
    }

    static String GetIpByHost(String hostname)
    {
        addrinfo hints, * res;
        in_addr addr;
        int err;
        memset(&hints, 0, sizeof(addrinfo));
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = AF_INET; // ipv4
        res = resolveHostnameRaw(hostname.c_str());
#if _WIN32
            //auto str_err = gai_strerrorA(err);
#else
            //auto str_err = gai_strerror(err);
#endif // _WIN32

        //if(!res)
        //    Throw("错误" + std::to_string(err) + String(str_err));
        addr.s_addr = ((sockaddr_in*)(res->ai_addr))->sin_addr.s_addr;
        char str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addr, str, sizeof(str));
        Log(false, _XOR_("DNS Resolving str: %s\n"), str);
        freeaddrinfo(res);
        return str;
    }

    static Socket GetSocket()
    {
#ifdef _WIN32
        // 初始化。,WSA windows异步套接字
        WSADATA inet_WsaData;                                          //
        const auto result = WSAStartup(MAKEWORD(2, 0), &inet_WsaData); // socket2.0版本
        switch (result)
        {
        case WSASYSNOTREADY:
            WSACleanup();
            Throw(_XOR_("底层网络子系统尚未准备好进行网络通信"));
            break;
        case WSAVERNOTSUPPORTED:
            WSACleanup();
            Throw(_XOR_("此特定 Windows 套接字实现不提供请求的 Windows 套接字支持版本"));
            break;
        case WSAEINPROGRESS:
            WSACleanup();
            Throw(_XOR_("正在进行阻塞的 Windows Sockets 1.1 操作"));
            break;
        case WSAEPROCLIM:
            WSACleanup();
            Throw(_XOR_("已达到 Windows 套接字实现支持的任务数限制"));
            break;
        }

        if (LOBYTE(inet_WsaData.wVersion) != 2 || HIBYTE(inet_WsaData.wVersion) != 0)
        { // 高位字节指明副版本、低位字节指明主版本
            WSACleanup();
            Throw(_XOR_("wsa初始化错误"));
        }
#endif
        auto tcp_socket = socket(AF_INET, SOCK_STREAM, 0); // ipv4,tcp,tcp或udp该参数可为0

        int attempts = 100;
        while (attempts-- > 0) {
            if (tcp_socket != INVALID_SOCKET) break;
            tcp_socket = socket(AF_INET, SOCK_STREAM, 0); // ipv4,tcp,tcp或udp该参数可为0
            Sleep(10);
            Log(false, _XOR_("Attempting make socket: %d\n"), tcp_socket);
        }

        Log(false, _XOR_("Has Socket: %d\n"), tcp_socket);
        return tcp_socket;
    }

    const String crlf = _XOR_("\r\n");
    const String crlf_crlf = _XOR_("\r\n\r\n");
    static void PushStr2Vec(const String& str, std::vector<char>& vec) { vec.insert(vec.end(), str.begin(), str.end()); }

    namespace Payload
    {
        struct Binary
        {
            std::vector<char> data;
            String file_name;
            String type;
        };

        class FormData
        {
            std::vector<std::pair<String, std::vector<char>>> data_;
            String boundary_;

        public:
            FormData() { boundary_ = _XOR_("----SionBoundary") + std::to_string(std::uintptr_t(this)); }
            ~FormData() {}
            void Append(String name, Binary value)
            {
                std::vector<char> res;
                String filename = value.file_name.size() ? _XOR_("; filename=\"") + value.file_name + _XOR_("\"") : "";
                String str = "--" + boundary_ + crlf;
                str += _XOR_("Content-Disposition: form-data; name=\"") + name + "\"";
                str += filename;
                str += crlf;
                if (value.type != "")
                {
                    str += _XOR_("Content-type: ") + value.type;
                    str += crlf;
                }
                str += crlf;
                PushStr2Vec(str, res);
                res.insert(res.end(), value.data.begin(), value.data.end());
                PushStr2Vec(crlf, res);
                data_.push_back({ name, res });
            }
            void Append(String name, String value)
            {
                std::vector<char> res;
                String str = "--" + boundary_ + crlf;
                str += _XOR_("Content-Disposition: form-data; name=\"") + name + "\"" + crlf;
                str += crlf;
                str += value;
                str += crlf;
                PushStr2Vec(str, res);
                data_.push_back({ name, res });
            }
            bool Remove(String key)
            {
                for (size_t i = 0; i < data_.size(); i++)
                {
                    if (data_[i].first == key)
                    {
                        data_.erase(data_.begin() + i);
                        return true;
                    }
                }
                return false;
            }
            const std::vector<std::pair<String, std::vector<char>>>& Data() const { return data_; }
            String GetContentType() { return _XOR_("multipart/form-data; boundary=") + boundary_; }
            std::vector<char> Serialize()
            {
                std::vector<char> res;
                for (auto& i : data_)
                {
                    res.insert(res.end(), i.second.begin(), i.second.end());
                }
                res.push_back(_XORC_('-'));
                res.push_back(_XORC_('-'));
                PushStr2Vec(boundary_, res);
                res.push_back(_XORC_('-'));
                res.push_back(_XORC_('-'));
                return res;
            }
        };
    } // namespace Payload

    class Header
    {
    public:
        using RawT = typename std::vector<std::pair<sion::String, sion::String>>;
        Header() {};
        ~Header() {};
        const RawT& Data() const { return data; }
        bool Remove(String key)
        {
            for (size_t i = 0; i < data.size(); i++)
            {
                if (data[i].first == key)
                {
                    data.erase(data.begin() + i);
                    return true;
                }
            }
            return false;
        }
        void RemoveAll(String key)
        {
            while (Remove(key))
            {
            }
        }
        Header(const RawT& other) { data = other; }
        // 添加一个键值对到头中
        void Add(String k, String v) { data.push_back({ k, v }); }
        // 获取头的键所对应的所有值
        std::vector<String> GetAll(String key) const
        {
            key = key.ToLowerCase();
            std::vector<String> res;
            for (auto& i : data)
            {
                if (i.first == key)
                {
                    res.push_back(i.second);
                }
            }
            return res;
        }
        // 获取头的键所对应的值，以最后一个为准
        String Get(String key) const
        {
            key = key.ToLowerCase();
            for (int i = static_cast<int>(data.size()) - 1; i >= 0; i--)
            {
                if (data[i].first == key)
                {
                    return data[i].second;
                }
            }
            return "";
        }

    private:
        RawT data;
    };

    enum class Method
    {
        Get,
        Post,
        Put,
        Delete
    };

    class Response
    {
        friend Request;
        bool is_chunked_ = false;  // 是否分块编码
        int content_length_ = 0;   // 正文长度
        std::vector<char> source_; // 源响应报文
        String protocol_version_;
        String code_;
        String status_;
        std::vector<char> body_; // 响应体
        Header response_header_; // 响应头
    public:
        Response() {};
        ~Response() {};

        Response(std::vector<char> source)
        {
            source_ = source;
            ParseHeader();
            ParseBody();
        }

        const std::vector<char>& Body() const { return body_; }
        const String Code() const { return code_; };
        const String Status() const { return status_; };
        const int ContentLength() const { return content_length_; };
        String StrBody() { return body_.size() == 0 ? "" : std::string(body_.data(), 0, body_.size()); }
        const Header& GetHeader() const { return response_header_; };

    private:
        size_t resp_body_start_pos_ = -1;

        String Sourse2Str() { return source_.size() == 0 ? "" : std::string(source_.data(), 0, source_.size()); }

        bool CanParseHeader()
        {
            auto buf_str = Sourse2Str();
            if (resp_body_start_pos_ == -1 && buf_str.find(crlf_crlf) != -1)
            {
                resp_body_start_pos_ = buf_str.find(crlf_crlf) + 4;
            }
            return resp_body_start_pos_ != std::string::npos;
        }

        void ParseHeader()
        {
            String buf_str = Sourse2Str();
            auto header_str = buf_str.substr(0, resp_body_start_pos_);
            auto data = String(header_str).Split(crlf);
            if (data.size() == 0)
            {
                return;
            }
            // 第一行
            auto first_line = data[0].Split(" ", 2);
            check(first_line.size() == 3, _XOR_("解析错误\n") + buf_str);
            protocol_version_ = first_line[0].Trim();
            code_ = first_line[1].Trim();
            status_ = first_line[2].Trim();
            data.erase(data.begin());
            // 头
            for (auto& x : data)
            {
                auto pair = x.Split(":", 1);
                if (pair.size() == 2)
                {
                    response_header_.Add(pair[0].Trim().ToLowerCase(), pair[1].Trim());
                }
            }
            String content_len = response_header_.Get(_XOR_("content-length"));
            content_length_ = content_len != "" ? stoi(content_len) : content_length_;
            is_chunked_ = response_header_.Get(_XOR_("Transfer-Encoding")) == _XOR_("chunked");
            body_.insert(body_.end(), source_.begin() + resp_body_start_pos_, source_.end());
        }

        void ParseBody()
        {
            const auto& sc = body_;
            if (sc.size() == 0 || !is_chunked_)
            {
                return;
            }
            std::vector<char> pure_source_char;
            // 获取下一个\r\n的位置
            int crlf_pos = 0;
            auto get_next_crlf = [&](int leap) {
                for (int i = crlf_pos + leap; i < static_cast<int>(sc.size() - 1); i++)
                {
                    if (sc[i] == _XORC_('\r') && sc[i + 1] == _XORC_('\n'))
                    {
                        crlf_pos = i;
                        return i;
                    }
                }
                return -1;
                };
            int left = -2; // 这里-2是因为第一个数量是400\r\n这样的，而其它的是\r\n400\r\n。所以要对第一次进行补偿
            int right = get_next_crlf(0);
            while (left != -1 && right != -1)
            {
                auto count = std::string(sc.begin() + 2 + left, sc.begin() + right); // 每个分块开头写的数量
                auto count_num = stoi(count, nullptr, 16);                           // 那数量是16进制
                if (count_num == 0)                                                  // 最后一个 0\r\n\r\n，退出
                {
                    break;
                }
                auto chunked_start = sc.begin() + right + 2; // 每个分块正文的开始位置
                pure_source_char.insert(pure_source_char.end(), chunked_start, chunked_start + count_num);
                left = get_next_crlf(count_num + 2); //  更新位置lpv
                right = get_next_crlf(1);
            }
            body_ = pure_source_char;
            content_length_ = static_cast<int>(pure_source_char.size());
        }
    };

    struct HttpProxy
    {
        int port{};
        String host;
    };

    class Request
    {
        std::vector<char> source_;
        String method_;
        String path_;
        String protocol_;
        String ip_;
        String url_;
        String host_;
        std::vector<char> request_body_;
        String protocol_version_ = _XOR_("HTTP/1.1");
        Header request_header_;
        HttpProxy proxy_;
        bool enable_proxy_ = false;
        int port_ = 80;

    public:
        Request() {};
        ~Request() {};

        Request& SetHttpMethod(sion::Method method)
        {
            switch (method)
            {
            case Method::Get:
                method_ = _XOR_("GET");
                break;
            case Method::Post:
                method_ = _XOR_("POST");
                break;
            case Method::Put:
                method_ = _XOR_("PUT");
                break;
            case Method::Delete:
                method_ = _XOR_("DELETE");
                break;
            }
            return *this;
        }

        Request& SetHttpMethod(String other)
        {
            method_ = other;
            return *this;
        }

        Request& SetUrl(String url)
        {
            url_ = url;
            return *this;
        }

        Request& SetBody(String body)
        {
            request_body_.clear();
            PushStr2Vec(body, request_body_);
            return *this;
        }

        Request& SetBody(Payload::Binary body)
        {
            request_body_.clear();
            request_body_.insert(request_body_.begin(), body.data.begin(), body.data.end());
            if (body.type != "")
            {
                request_header_.RemoveAll(_XOR_("Content-Type"));
                request_header_.Add(_XOR_("Content-Type"), body.type);
            }
            return *this;
        }

        Request& SetBody(Payload::FormData body)
        {
            request_body_ = body.Serialize();
            request_header_.RemoveAll(_XOR_("Content-Type"));
            request_header_.Add(_XOR_("Content-Type"), body.GetContentType());
            return *this;
        }

        Request& SetHeader(Header header)
        {
            request_header_ = header;
            return *this;
        }

        Request& SetHeader(String k, String v)
        {
            request_header_.Add(k, v);
            return *this;
        }

        Request& SetProxy(HttpProxy proxy)
        {
            enable_proxy_ = true;
            proxy_ = proxy;
            return *this;
        }

        Response Send(sion::Method method, String url)
        {
            SetHttpMethod(method);
            return Send(url);
        }

        Response Send() { return Send(url_); }
#ifndef SION_DISABLE_SSL
    private:
        void PrintSSLErrors()
        {
            unsigned long errCode = 0;
            while ((errCode = ERR_get_error()) != 0) {
                char buf[256];
                ERR_error_string_n(errCode, buf, sizeof(buf));
                Log(false, buf);  // your logger instead of fprintf
            }
        }

        bool SeedDRBG() {
            if (RAND_status() == 1) {
                // DRBG is already sufficiently seeded
                return true;
            }

            unsigned char seed[32];

#ifdef _WIN32
            // Windows: use BCryptGenRandom
            BCRYPT_ALG_HANDLE hProvider = nullptr;
            if (BCryptOpenAlgorithmProvider(&hProvider, BCRYPT_RNG_ALGORITHM, nullptr, 0) != 0)
                return false;

            if (BCryptGenRandom(hProvider, seed, sizeof(seed), 0) != 0) {
                BCryptCloseAlgorithmProvider(hProvider, 0);
                return false;
            }

            BCryptCloseAlgorithmProvider(hProvider, 0);
#else
            // Linux/Unix: read from /dev/urandom
            FILE* f = fopen(_XOR_("/dev/urandom"), _XOR_("rb"));
            if (!f || fread(seed, 1, sizeof(seed), f) != sizeof(seed)) {
                if (f) fclose(f);
                return false;
            }
            fclose(f);
#endif

            // Seed OpenSSL DRBG
            RAND_seed(seed, sizeof(seed));
            return RAND_status() == 1;
        }

        Response SendBySSL(Socket socket)
        {
            // Initialize OpenSSL first
            SSL_library_init();
            OpenSSL_add_all_algorithms();
            SSL_load_error_strings();
            ERR_load_crypto_strings();

            SeedDRBG();
            auto method = TLS_method();
            if (!method) {
                Log(false, _XOR_("method IS FAIL"));
                PrintSSLErrors();
            }

            auto ssl_ctx = SSL_CTX_new(method);
            if (!ssl_ctx) {
                Log(false, _XOR_("ssl_ctx IS FAIL"));
                PrintSSLErrors();
            }

            auto ssl = SSL_new(ssl_ctx);
            if (!ssl) {  // Changed from !ssl_ctx to !ssl
                Log(false, _XOR_("ssl IS FAIL"));
                PrintSSLErrors();
                SSL_CTX_free(ssl_ctx);
            }

            check(ssl != nullptr && ssl_ctx != nullptr, _XOR_("openssl初始化异常"));

            // Configure SSL context for better compatibility
            SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);
            SSL_CTX_set_options(ssl_ctx, SSL_OP_ALL | SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3);

            SSL_set_fd(ssl, socket);
            SSL_connect(ssl);
            SSL_write(ssl, source_.data(), int(source_.size()));
            auto resp = ReadResponse(socket, ssl);
            SSL_shutdown(ssl);
            SSL_free(ssl);
            SSL_CTX_free(ssl_ctx);
            return resp;
        }

#endif
    public:
        Response Send(String url)
        {
            check<std::invalid_argument>(method_.length(), _XOR_("请求方法未定义"));
            std::smatch m;
#ifdef SION_DISABLE_SSL
            bool enable_ssl = false;
#else
            bool enable_ssl = true;
#endif
            if (enable_ssl || enable_proxy_)
            {
                std::regex url_parse(_XOR_(R"(^(http|https)://([\w.-]*):?(\d*)(/?.*)$)"));
                regex_match(url, m, url_parse);
                check<std::invalid_argument>(m.size() == 5, _XOR_("url格式不对或者是用了除http(s)外的协议"));
                protocol_ = m[1];
                port_ = m[3].length() == 0 ? (protocol_ == _XOR_("http") ? 80 : 443) : stoi(m[3]);
            }
            else
            {
                std::regex url_parse(_XOR_(R"(^(http)://([\w.-]*):?(\d*)(/?.*)$)"));
                regex_match(url, m, url_parse);
                check<std::invalid_argument>(m.size() == 5, _XOR_("url格式不对或者是用了除http外的协议"));
                protocol_ = m[1];
                port_ = m[3].length() == 0 ? 80 : stoi(m[3]);
            }
            host_ = m[2];
            path_ = m[4].length() == 0 ? _XOR_("/") : m[4].str();

            Socket socket = GetSocket();
            try
            {
                Connection(socket, host_);
                BuildRequestString();
                if (protocol_ == _XOR_("http") || enable_proxy_)
                {
                    Log(false, _XOR_("Send Before\n"));
                    send(socket, source_.data(), static_cast<int>(source_.size()), 0);
                    Log(false, _XOR_("Send After\n"));
                    return ReadResponse(socket);
                }
#ifndef SION_DISABLE_SSL
                else // if (protocol_ == "https")
                {
                    return SendBySSL(socket);
                }
#endif
            }
            catch (const std::exception& e)
            {
#ifdef _WIN32
                WSACleanup();
#endif
                Throw(e.what());
            }
            throw Error(_XOR_("unreachable code"));
        }

    private:
        void BuildRequestString()
        {
            request_header_.Add(_XOR_("Host"), host_);
            request_header_.Add(_XOR_("Content-Length"), std::to_string(request_body_.size()));
            auto request_target = enable_proxy_ ? url_ : path_;
            String source_str = method_ + " " + request_target + " " + protocol_version_ + crlf;
            for (auto& x : request_header_.Data())
            {
                source_str += x.first + ": " + x.second + crlf;
            }
            source_str += crlf;
            PushStr2Vec(source_str, source_);
            source_.insert(source_.end(), request_body_.begin(), request_body_.end());
        }

        void Connection(Socket socket, String host)
        {
            in_addr sa{};
            ip_ = host.HasLetter() ? GetIpByHost(host) : host;
            auto target_ip = enable_proxy_ ? (proxy_.host.HasLetter() ? GetIpByHost(proxy_.host) : proxy_.host) : ip_;
            check<std::invalid_argument>((inet_pton(AF_INET, target_ip.c_str(), &sa) != -1), _XOR_("地址转换错误"));
            sockaddr_in saddr{};
            saddr.sin_family = AF_INET;
            saddr.sin_port = htons(enable_proxy_ ? proxy_.port : port_);
            saddr.sin_addr = sa;
            Log(false, _XOR_("Before connect()"));

            /*if (connect(socket, (sockaddr*)&saddr, sizeof(saddr)) != 0)
            {*/
            if (WSAConnect(
                socket,
                (sockaddr*)&saddr,
                sizeof(saddr),
                NULL,   // lpCallerData
                NULL,   // lpCalleeData
                NULL,   // lpSQOS
                NULL    // lpGQOS
            ) != 0) {
                Log(false, _XOR_("After connect()"));
                String err = _XOR_("连接失败:\n");
                err += _XOR_("Host:") + host_ + _XOR_("\n");
                err += _XOR_("Ip:") + ip_ + _XOR_("\n");
                if (enable_proxy_)
                {
                    err += _XOR_("Proxy IP:") + target_ip + _XOR_("\n");
                    err += _XOR_("Proxy Host:") + proxy_.host + _XOR_("\n");
                }
#ifdef _WIN32
                err += _XOR_("错误码：") + std::to_string(WSAGetLastError());
#else
                err += String(_XOR_("error str:")) + strerror(errno);
#endif
                Throw(err);
            }
            Log(false, _XOR_("Connection made\n"));
        }
#ifndef SION_DISABLE_SSL
        Response ReadResponse(Socket socket, SSL* ssl = nullptr)
#else
        Response ReadResponse(Socket socket)
#endif
        {
            const int buf_size = 2048;
            std::array<char, buf_size> buf{ 0 };
            auto Read = [&]() {
                buf.fill(0);
                int status = 0;
                if (protocol_ == _XOR_("http") || enable_proxy_)
                {
                    Log(false, _XOR_("Before READ\n"));
                    status = recv(socket, buf.data(), buf_size - 1, 0);
                    Log(false, _XOR_("After READ: %d\n"), status);
                }
#ifndef SION_DISABLE_SSL
                else if (protocol_ == "https")
                {
                    status = SSL_read(ssl, buf.data(), buf_size - 1);
                }
#endif
                check<PeerConnectionClose>(status != 0);
                check(status > 0, _XOR_("网络异常,Socket错误码：") + std::to_string(status));
                return status;
                };
            Response resp;
            auto read_count = 0;
            // 读取解析头部信息
            while (true)
            {
                read_count = Read();
                if (read_count > 0)
                {
                    resp.source_.insert(resp.source_.end(), buf.data(), buf.data() + read_count);
                }
                if (resp.CanParseHeader())
                {
                    break;
                }
            }

            resp.ParseHeader();
            // 检查是否接收完
            auto check_end = [&] {
                const auto& body = resp.Body();
                if (resp.is_chunked_)
                {
                    if (body.size() < 7)
                    {
                        return false;
                    }
                    auto chunked_end_offset = body.size() - 4;
                    auto chunked_end_iter = body.begin() + chunked_end_offset;
                    auto chunked_end = std::string(chunked_end_iter, chunked_end_iter + 4);
                    if (chunked_end != crlf_crlf)
                    {
                        return false;
                    }
                    auto chunked_start_offset = chunked_end_offset - 1;
                    // 有些不是\r\n0\r\n\r\n 而是\r\n000000\r\n\r\n
                    for (auto& i = chunked_start_offset; i >= 2; i--)
                    {
                        auto r = body[i];
                        if (r != _XORC_('0'))
                        {
                            break;
                        }
                        if (body[i - 1] == _XORC_('\n') && body[i - 2] == _XORC_('\r'))
                        {
                            return true;
                        }
                    }
                }
                else
                {
                    return body.size() == resp.content_length_;
                }
                return false;
                };
            // 循环读取接收
            while (!check_end())
            {
                read_count = Read();
                resp.body_.insert(resp.body_.end(), buf.begin(), buf.begin() + read_count);
            }
#ifdef _WIN32
            closesocket(socket);
            WSACleanup();
#else
            close(socket);
#endif
            resp.ParseBody();
            return resp;
        }
    };

    static Response Fetch(String url, Method method = Method::Get, Header header = Header(), String body = "")
    {
        return Request().SetUrl(url).SetHttpMethod(method).SetHeader(header).SetBody(body).Send();
    }
    enum AsyncResponseReceiveMode
    {
        callback,
        queue,
        future
    };

    struct AsyncResponse
    {
        Response resp;
        int id{};
        String err_msg;
    };

    struct AsyncPackage
    {
        Request request;
        std::function<void(AsyncResponse)> callback;
        int id{};
        AsyncResponseReceiveMode received_mode{};
    };

    class Async
    {
        int thread_num_ = 6;
        std::queue<AsyncPackage> queue_;
        std::mutex m_;
        std::condition_variable cv_;
        std::condition_variable waiting_resp_cv_;
        std::map<int, std::thread> threads_;
        bool running_ = false;
        bool throw_if_has_err_msg = false;
        std::atomic_bool stopped_ = false;
        std::atomic_int incr_id = 0;
        bool is_block_ = false;
        std::mutex waiting_resp_queue_mutex_;
        std::vector<AsyncResponse> waiting_handle_response_;

    public:
        ~Async()
        {
            stopped_ = true;
            cv_.notify_all();
            std::unique_lock<std::mutex> lk(m_);
            auto& ts = threads_;
            cv_.wait(lk, [&] { return ts.empty(); }); // 等待所有线程退出
        }
        Async& SetThreadNum(int num)
        {
            thread_num_ = num;
            return *this;
        }
        Async& SetBlock(bool wait)
        {
            is_block_ = wait;
            return *this;
        }
        Async& SetThrowIfHasErrMsg(bool op)
        {
            throw_if_has_err_msg = op;
            return *this;
        }

        AsyncResponse GetTargetResp(int id)
        {
            auto& queue = waiting_handle_response_;
            for (size_t i = 0; i < queue.size(); i++)
            {
                auto& target = queue[i];
                if (target.id == id)
                {
                    auto r = queue[i];
                    if (throw_if_has_err_msg && r.err_msg.size())
                    {
                        Throw(r.err_msg);
                    }
                    queue.erase(queue.begin() + i);
                    return r;
                }
            }
            throw Error(_XOR_("unreachable code"));
        }

        AsyncResponse Await(int id, int timeout_ms = 0)
        {
            std::unique_lock<std::mutex> lk(waiting_resp_queue_mutex_);
            auto& queue = waiting_handle_response_;
            auto check = [&] {
                for (auto& i : queue)
                {
                    if (i.id == id)
                    {
                        return true;
                    }
                }
                return false;
                };
            if (check())
            {
                return GetTargetResp(id);
            }
            if (timeout_ms != 0)
            {
                waiting_resp_cv_.wait_for(lk, std::chrono::milliseconds(timeout_ms), check);
                if (!check())
                {
                    throw AsyncAwaitTimeout();
                }
            }
            else
            {
                waiting_resp_cv_.wait(lk, check);
            }
            return GetTargetResp(id);
        }

        void Start()
        {
            check<std::logic_error>(!running_, _XOR_("一个线程池实例只能start一次"));
            for (int i = 0; i < thread_num_; i++)
            {
                threads_[i] = std::thread([&, i] { AsyncLoop(i); });
            }
            running_ = true;
            if (is_block_)
            {
                for (auto& i : threads_)
                {
                    i.second.join();
                }
            }
            else
            {
                for (auto& i : threads_)
                {
                    i.second.detach();
                }
            }
        }

        int Run(std::function<Request()> fn)
        {
            auto id = ++incr_id;
            {
                std::lock_guard<std::mutex> lock(m_);
                AsyncPackage pkg;
                pkg.request = fn();
                pkg.id = id;
                pkg.received_mode = AsyncResponseReceiveMode::queue;
                queue_.push(pkg);
            }
            cv_.notify_one();
            return id;
        }

        void Run(std::function<Request()> fn, std::function<void(AsyncResponse)> cb)
        {
            {
                std::lock_guard<std::mutex> lock(m_);
                AsyncPackage pkg;
                pkg.callback = cb;
                pkg.request = fn();
                pkg.received_mode = AsyncResponseReceiveMode::callback;
                queue_.push(pkg);
            }
            cv_.notify_one();
        }

        std::vector<AsyncResponse> GetAvailableResponse()
        {
            std::lock_guard<std::mutex> m(waiting_resp_queue_mutex_);
            auto available_resp_queue = waiting_handle_response_;
            waiting_handle_response_ = {};
            return available_resp_queue;
        }

    private:
        void AsyncLoop(int id)
        {
            AsyncPackage pkg;
            while (!stopped_.load())
            {
                std::unique_lock<std::mutex> lk(m_);
                cv_.wait(lk, [&] { return !queue_.empty() || stopped_.load(); });
                if (stopped_.load())
                {
                    break;
                }
                pkg = queue_.front();
                queue_.pop();
                lk.unlock(); // 提前解锁，不等析构再解，防止notify_one拉起后又马上阻塞
                cv_.notify_one();
                Response resp;
                String err_msg;
                if (stopped_.load())
                {
                    break;
                }
                try
                {
                    resp = pkg.request.Send();
                }
                catch (const std::exception& e)
                {
                    err_msg = e.what();
                }
                if (stopped_.load())
                {
                    break;
                }
                AsyncResponse resp_pkg;
                resp_pkg.id = pkg.id;
                resp_pkg.resp = resp;
                resp_pkg.err_msg = err_msg;
                if (pkg.received_mode == AsyncResponseReceiveMode::queue)
                {
                    std::lock_guard<std::mutex> m(waiting_resp_queue_mutex_);
                    waiting_handle_response_.push_back(resp_pkg);
                    waiting_resp_cv_.notify_all();
                }
                else if (pkg.received_mode == AsyncResponseReceiveMode::callback)
                {
                    try
                    {
                        pkg.callback(resp_pkg);
                    }
                    catch (const std::exception& e)
                    {
                        std::cerr << e.what() << _XORC_('\n');
                    }
                }
            }
            {
                std::lock_guard<std::mutex> m(m_);
                threads_.erase(id);
                cv_.notify_one();
            }
        }
    };

} // namespace sion