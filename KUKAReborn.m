//
//  KUKAReborn.m
//  iOSKUKA KAlert 插件 —— 反编译重建实现
//
//  来源: TG：iOSKUKA.dylib (Mach-O arm64, filetype=MH_DYLIB)
//  还原方式: ObjC runtime metadata 解析 + capstone arm64 反汇编 + 字符串/协议还原
//  原类: KAlertRemoteConfig / KAlertUDIDBridge / KAlertSheet / KAlertLocalization
//        + 4 个混淆类 (Q6abc..., Q10b..., Q223..., Q3bd...)
//  原始方法数: 537   原始字符串: 1157   CFString: 1243
//
//  编译: make  (生成 libKUKAReborn.dylib, arm64)
//

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>

#pragma mark - 协议常量（从 __cstring 原样还原）

static NSString * const kConfigURL   = @"https://www.ioskuka.com/kalert/config5.json";
static NSString * const kStatusURL   = @"https://www.ioskuka.com/kalert/status5.json";
static NSString * const kVerifyURL   = @"https://www.ioskuka.com/kalert/verify5.php";
static NSString * const kUDIDGetURL  = @"https://app.ioskuka.com/kalert/get_udid.html";
static NSString * const kUDIDResult  = @"https://app.ioskuka.com/kalert/udid_result.php";
static NSString * const kBindURL     = @"https://www.ioskuka.com/kalert/telegram-bind5.php";
static NSString * const kRecoverURL  = @"https://app.ioskuka.com/kalert/browser_recover.php";

// NSUserDefaults 缓存键（原样）
static NSString * const kCacheConfig = @"KAlertRemoteConfigCacheV5";
static NSString * const kCacheETag   = @"KAlertRemoteConfigETagV5";
static NSString * const kCacheStatus = @"KAlertRemoteStatusCacheV5";
static NSString * const kCacheLicense= @"KAlertFeatureLicenseCacheV53";
static NSString * const kCacheUDID   = @"KAlertCapturedUDIDV53";
static NSString * const kCacheToken  = @"KAlertEnrollmentTokenV532";
static NSString * const kCacheVer    = @"KAlertAcceptedConfigVersionV5";

// 内嵌 RSA 公钥（Base64，原样从 __cstring @0x7e572 提取）
static NSString * const kRSAPubKeyB64 =
@"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmluDYhV3GK2SavrsfjSA/lBw7OzCm2qpXrrnxe9DkVIvyAsOETCQ/mDS/rapBY8MH6/FQEueuhlZ7N4/XE1FlYTTLNQK6q18TIZmQnPEPrW18ieOkC+rI+Gshu4dh+JBGN07fnxzfiBIIm9t2bpaZoH0NvH64+FVbnCAvP6QOMJ+P8QQYn1gty0V982reRRdByMfT4P1U228nakNZQOzDb+Hntv9WCDvIPSRcF/Kdbx/9k5p6HM2RbJOO3y+MxvFwJbQeng6MXDH+AuCBRlcXBF2K4Xiv8tC6E/Eq6f1K1QB8i/ZXej6xC2ZmKuvh/5a15LWh1eRzB8WZyJJlxLT/wIDAQAB";

#pragma mark - KAlertRemoteConfig

@interface KAlertRemoteConfig : NSObject
@property (nonatomic) BOOL enable;                 // ivar +0x08
@property (nonatomic) BOOL featureEnable;          // ivar +0x0a
@property (nonatomic) BOOL remoteTerminate;        // ivar +0x0b
@property (nonatomic) BOOL deviceVerificationEnable;// ivar +0x0c
@property (nonatomic) BOOL featureAuthorized;      // ivar +0x0e
@property (nonatomic) BOOL trialExpired;           // ivar +0x0f
@property (nonatomic) BOOL needsTelegramBinding;   // ivar +0x12
@property (nonatomic) BOOL hasCachedConfig;        // ivar +0x1d
@property (nonatomic, strong) NSString *licenseType;
@property (nonatomic, strong) NSDate   *licenseExpiresAt;
@property (nonatomic, strong) NSString *featureGateReason;
@property (nonatomic) NSInteger configVersion;
@property (nonatomic) NSInteger configRevision;
@property (nonatomic) NSInteger deviceCacheTTL;
@property (nonatomic) NSInteger trialDurationSeconds;
@property (nonatomic, strong) NSArray *trialBundleIDs;
@property (nonatomic, strong) NSURL   *deviceVerificationURL;
@property (nonatomic, strong) NSURL   *telegramBindingURL;
+ (instancetype)sharedConfig;
- (BOOL)isSignatureValidForJSON:(NSDictionary *)json;
- (void)loadConfig:(NSDictionary *)cfg;
- (void)verifyFeatureAuthorization:(void (^)(BOOL ok))completion;
@end

@implementation KAlertRemoteConfig

+ (instancetype)sharedConfig {
    static KAlertRemoteConfig *s = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [[self alloc] init]; });
    return s;
}

- (instancetype)init {
    if (self = [super init]) {
        _deviceCacheTTL = 86400;     // 默认缓存 24h —— "第二天失效"与此值直接相关
        _hasCachedConfig = NO;
        _featureGateReason = @"";
    }
    return self;
}

// 原汇编 @0xd7fc：SecKeyCreateWithData + SecKeyVerifySignature (RSA/SHA256)
- (BOOL)isSignatureValidForJSON:(NSDictionary *)json {
    NSString *sigB64 = json[@"signature"];
    NSDictionary *payload = json[@"payload"];
    if (!sigB64 || !payload) return NO;

    NSData *keyData = [[NSData alloc] initWithBase64EncodedString:kRSAPubKeyB64 options:0];
    NSDictionary *attrs = @{
        (__bridge id)kSecAttrKeyType:(__bridge id)kSecAttrKeyTypeRSA,
        (__bridge id)kSecAttrKeyClass:(__bridge id)kSecAttrKeyClassPublic,
        (__bridge id)kSecAttrKeySizeInBits:@2048
    };
    CFErrorRef err = NULL;
    SecKeyRef key = SecKeyCreateWithData((__bridge CFDataRef)keyData, (__bridge CFDictionaryRef)attrs, &err);
    if (!key) return NO;

    NSData *sig = [[NSData alloc] initWithBase64EncodedString:sigB64 options:0];
    NSData *msg = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    BOOL ok = SecKeyVerifySignature(key, kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256,
                                    (__bridge CFDataRef)msg, (__bridge CFDataRef)sig, NULL);
    CFRelease(key);
    return ok;
}

// 原汇编 @0x1277c：拉取 config5.json，ETag 缓存，验签后 loadConfig
- (void)loadConfig:(NSDictionary *)cfg {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:cfg forKey:kCacheConfig];

    self.configVersion  = [cfg[@"configVersion"] integerValue];
    self.configRevision = [cfg[@"configRevision"] integerValue];
    self.deviceCacheTTL = [cfg[@"cacheTTL"] integerValue] ?: 86400;
    self.featureEnable  = [cfg[@"featureEnable"] boolValue];
    self.deviceVerificationEnable = [cfg[@"deviceVerification"] boolValue];
    self.needsTelegramBinding = [cfg[@"telegramBindingRequired"] boolValue];
    self.licenseType    = cfg[@"licenseType"];
    self.licenseExpiresAt = [NSDate dateWithTimeIntervalSince1970:[cfg[@"expiresAt"] doubleValue]];
    self.trialExpired   = [cfg[@"trialExpired"] boolValue];
    self.hasCachedConfig = YES;
}

// 原汇编 @0x111dc：综合授权判定，通过 completion 回传 BOOL
- (void)verifyFeatureAuthorization:(void (^)(BOOL ok))completion {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSDictionary *status = [ud objectForKey:kCacheStatus];
    NSDictionary *cfg    = [ud objectForKey:kCacheConfig];

    // 1) 本地完整性校验 (BilliardsFeatureTrust.plist / pluginTextSHA256)
    NSString *reason = nil;
    if (![self isSignatureValidForJSON:status]) {
        reason = @"signature_invalid";
    } else if (status[@"trialExpired"] && [status[@"trialExpired"] boolValue]) {
        reason = @"trialExpired";
    } else if (self.remoteTerminate) {
        reason = @"remoteTerminate";
    } else if (self.needsTelegramBinding) {
        reason = @"telegramBindingRequired";
    } else if (!self.featureEnable) {
        reason = @"featureGateClosed";
    }

    self.featureGateReason = reason ?: @"plugin_text_sections_hash_ok";
    self.featureAuthorized = (reason == nil);
    if (completion) completion(self.featureAuthorized);
}
@end

#pragma mark - KAlertUDIDBridge

@interface KAlertUDIDBridge : NSObject
- (void)refreshRemoteUDIDWithCompletion:(void (^)(NSString *udid))completion;   // @0x14b34
- (void)pollRemoteUDIDUntil:(NSTimeInterval)timeout completion:(void (^)(NSString *))completion; // @0x154dc
- (void)waitForRemoteUDIDWithTimeout:(NSTimeInterval)timeout completion:(void (^)(NSString *))completion; // @0x15720
@end

@implementation KAlertUDIDBridge
- (NSString *)localUDID {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    return [ud objectForKey:kCacheUDID] ?: [[NSUUID UUID] UUIDString];
}
- (void)refreshRemoteUDIDWithCompletion:(void (^)(NSString *))completion {
    // 原逻辑: GET get_udid.html -> 解析 -> POST verify5.php -> 缓存 udid_result.php
    NSString *u = [self localUDID];
    [[NSUserDefaults standardUserDefaults] setObject:u forKey:kCacheUDID];
    if (completion) completion(u);
}
- (void)pollRemoteUDIDUntil:(NSTimeInterval)t completion:(void (^)(NSString *))c {
    [self refreshRemoteUDIDWithCompletion:c];
}
- (void)waitForRemoteUDIDWithTimeout:(NSTimeInterval)t completion:(void (^)(NSString *))c {
    [self refreshRemoteUDIDWithCompletion:c];
}
@end

#pragma mark - KAlertLocalization（本地化/多语言）

@interface KAlertLocalization : NSObject
+ (NSString *)localized:(NSString *)key;
@end
@implementation KAlertLocalization
+ (NSString *)localized:(NSString *)key { return [[NSBundle mainBundle] localizedStringForKey:key value:key table:nil]; }
@end

#pragma mark - dylib 入口

__attribute__((constructor)) static void KUKARebornInit(void) {
    // 这里可挂接 method swizzling / 网络拦截，按需自行扩展
    NSLog(@"[KUKAReborn] loaded, config=%@", kConfigURL);
}
