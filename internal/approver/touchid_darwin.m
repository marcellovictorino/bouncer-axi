// Native owner-authentication dialog. Fingerprint is tried first; if it is unavailable,
// fails or the person chooses the password, the system's own account-password (or Apple
// Watch) dialog follows, which an agent cannot fill in. A fresh LAContext is used for
// every attempt so an earlier approval is never reused.
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

static int attempt(LAPolicy policy, NSString *reason, NSInteger *code) {
	LAContext *ctx = [[LAContext alloc] init];
	NSError *err = nil;
	if (![ctx canEvaluatePolicy:policy error:&err]) {
		*code = err ? err.code : LAErrorNotInteractive;
		return -1;
	}
	__block int result = 0;
	__block NSInteger rc = 0;
	dispatch_semaphore_t sem = dispatch_semaphore_create(0);
	[ctx evaluatePolicy:policy localizedReason:reason reply:^(BOOL success, NSError *e) {
		result = success ? 1 : 0;
		rc = e ? e.code : 0;
		dispatch_semaphore_signal(sem);
	}];
	dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
	*code = rc;
	return result;
}

// Returns 1 approved by fingerprint, 2 approved by password or watch, 0 refused or
// cancelled, -1 no owner authentication is available.
int bouncer_authenticate(const char *reason) {
	@autoreleasepool {
		NSString *r = [NSString stringWithUTF8String:reason];
		NSInteger code = 0;
		int bio = attempt(LAPolicyDeviceOwnerAuthenticationWithBiometrics, r, &code);
		if (bio == 1) {
			return 1;
		}
		if (bio == 0 && (code == LAErrorUserCancel || code == LAErrorSystemCancel || code == LAErrorAppCancel)) {
			return 0;
		}
		int pw = attempt(LAPolicyDeviceOwnerAuthentication, r, &code);
		if (pw == 1) {
			return 2;
		}
		return pw;
	}
}
