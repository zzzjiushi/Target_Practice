# Kioptrix_writeup

> #### 准备工作：
>
> 由于该靶机默认是桥接模式，通常打靶机用的都是nat模式，所以我们需要改一下他的配置文件，用编辑模式打开vmx文件，修改 `ethernet0.connectionType = "bridged"`为`nat`,并且，删除 `ethernet0.networkName = "Bridged"`，因为`networkname`比 `type`的权限更高，所以，优先使用`name`,删掉之后就可以变成nat模式了。

### 扫描靶机IP

```
nmap -sn 192.168.21.0/24
```

![image-20260322145729288](C:\Users\赵念\AppData\Roaming\Typora\typora-user-images\image-20260322145729288.png)

发现靶机的IP为：192.168.21.131

### 端口扫描

```
Starting Nmap 7.95 ( https://nmap.org ) at 2026-03-22 02:58 EDT
Nmap scan report for 192.168.21.131
Host is up (0.0030s latency).
Not shown: 65529 closed tcp ports (reset)
PORT     STATE SERVICE     VERSION
22/tcp   open  ssh         OpenSSH 2.9p2 (protocol 1.99)
| ssh-hostkey: 
|   1024 b8:74:6c:db:fd:8b:e6:66:e9:2a:2b:df:5e:6f:64:86 (RSA1)
|   1024 8f:8e:5b:81:ed:21:ab:c1:80:e1:57:a3:3c:85:c4:71 (DSA)
|_  1024 ed:4e:a9:4a:06:14:ff:15:14:ce:da:3a:80:db:e2:81 (RSA)
|_sshv1: Server supports SSHv1
80/tcp   open  http        Apache httpd 1.3.20 ((Unix)  (Red-Hat/Linux) mod_ssl/2.8.4 OpenSSL/0.9.6b)
| http-methods: 
|_  Potentially risky methods: TRACE
|_http-server-header: Apache/1.3.20 (Unix)  (Red-Hat/Linux) mod_ssl/2.8.4 OpenSSL/0.9.6b
|_http-title: Test Page for the Apache Web Server on Red Hat Linux
111/tcp  open  rpcbind     2 (RPC #100000)
| rpcinfo: 
|   program version    port/proto  service
|   100000  2            111/tcp   rpcbind
|   100000  2            111/udp   rpcbind
|   100024  1           1024/tcp   status
|_  100024  1           1026/udp   status
139/tcp  open  netbios-ssn Samba smbd (workgroup: dMYGROUP)
443/tcp  open  ssl/https   Apache/1.3.20 (Unix)  (Red-Hat/Linux) mod_ssl/2.8.4 OpenSSL/0.9.6b
|_http-server-header: Apache/1.3.20 (Unix)  (Red-Hat/Linux) mod_ssl/2.8.4 OpenSSL/0.9.6b
|_ssl-date: 2026-03-22T08:00:48+00:00; +1h01m51s from scanner time.
| ssl-cert: Subject: commonName=localhost.localdomain/organizationName=SomeOrganization/stateOrProvinceName=SomeState/countryName=--
| Not valid before: 2009-09-26T09:32:06
|_Not valid after:  2010-09-26T09:32:06
|_http-title: 400 Bad Request
| sslv2: 
|   SSLv2 supported
|   ciphers: 
|     SSL2_RC4_128_WITH_MD5
|     SSL2_DES_64_CBC_WITH_MD5
|     SSL2_DES_192_EDE3_CBC_WITH_MD5
|     SSL2_RC4_128_EXPORT40_WITH_MD5
|     SSL2_RC2_128_CBC_EXPORT40_WITH_MD5
|     SSL2_RC4_64_WITH_MD5
|_    SSL2_RC2_128_CBC_WITH_MD5
1024/tcp open  status      1 (RPC #100024)
MAC Address: 00:0C:29:31:4C:B5 (VMware)

Host script results:
|_smb2-time: Protocol negotiation failed (SMB2)
|_nbstat: NetBIOS name: KIOPTRIX, NetBIOS user: <unknown>, NetBIOS MAC: <unknown> (unknown)
|_clock-skew: 1h01m50s

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 25.70 seconds
```

扫描结果，可以看到它开通的端口还挺多，一共有6个端口：

##### 22/tcp 端口

标准SSH开放端口，`OpenSSH 2.9p2`版本较老

> `Server supports SSHv1`,SSHv1已经被彻底废弃，原因：
>
> - 加密设计有缺陷——使用弱加密算法，容易被破解
>
> - 容易被MITM（中间人攻击）
>
>   流程：连接SSH——攻击者拦截通信——篡改密钥交换——用户名密码被窃取，会话劫持
>
> - 无完整性保护

该点能打的利用性不高，因为在靶机环境中，不在真实网络。

##### 80/http端口

`Apache httpd 1.3.20 ((Unix)  (Red-Hat/Linux) mod_ssl/2.8.4 OpenSSL/0.9.6b)`

> `mod_ssl`是Apache服务器的一个功能模块，专门负责加密通信的模块，没有它，apache只能处理明文的HTTP，无法处理加密的HTTPS，而 `mod_ssl`也无法独立去加密，它通过调用 `openssl`加密库来完成加解密。
>
> `mod_ssl`的工作流程：
>
> 1. 请求接收和初始化：
>
>    客户端访问IP（443）端口，apache检测到是HTTPS请求，交给mod_ssl处理，mod_ssl调用openssl的API
>
> 2. SSL/TLS握手：
>
>    openssl接收mod_ssl的指令开始执行
>
> 3. 数据传输阶段
>
> 4. 会话结束
>
>    通信完成后，mod_ssl调用openssl：”销毁会话密钥，释放加密资源“——openssl清理内存，mod_ssl关闭加密通道

**CVE：**mod_ssl缓冲区溢出

原理：mod_ssl在处理ssl会话缓存(shm/dbm模式)时：

- 服务器会把用户的SSL会话信息（含客户端证书）存到一块固定大小的内存（缓冲区）
- 它调用Openssl的 `i2d_SSL_SESSION`函数序列化会话数据
- mod_ssl没检查数据长度，直接往缓冲区里面塞
- 溢出后可以改写程序执行流程——远程执行任意代码——直接拿到root



##### 443端口 HTTPS(加密网页)

这是HTTPS加密网页的端口，和80端口的信息一样，用的都是mod_ssl的有漏洞版本。



##### 139端口 

`139/tcp  open  netbios-ssn Samba smbd (workgroup: dMYGROUP)`，可以看到它跑的是samba服务

> samba是一套让Linux/unix机器，能和Windows电脑互相共享文件，打印机的软件；`smbd` 是samba的守护进程(后台服务)

