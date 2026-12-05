// Native owner-authentication dialog. The policy is LAPolicyDeviceOwnerAuthentication:
// Touch ID first, then Apple Watch or the Mac account password in the system's own
// dialog, which an agent cannot fill in. A fresh LAContext is used every call so an
// earlier approval is never reused.
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

// Returns 1 approved, 0 refused or cancelled, -1 unavailable. *biometric is 1 when
// a fingerprint reader was usable for this call.
int bouncer_authenticate(const char *reason, int *biometric) {
	@autoreleasepool {
		LAContext *ctx = [[LAContext alloc] init];
		NSError *err = nil;
		if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err]) {
			return -1;
		}
		LAContext *probe = [[LAContext alloc] init];
		*biometric = [probe canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:nil] ? 1 : 0;
		__block int result = 0;
		dispatch_semaphore_t sem = dispatch_semaphore_create(0);
		NSString *r = [NSString stringWithUTF8String:reason];
		[ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication localizedReason:r
			reply:^(BOOL success, NSError *e) {
				result = success ? 1 : 0;
				dispatch_semaphore_signal(sem);
			}];
		dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
		return result;
	}
}
