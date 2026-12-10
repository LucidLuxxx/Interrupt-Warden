# Interrupt-Warden

All in one Interrupt tool. 

To download the pre-compiled executable:
<img width="1919" height="1079" alt="Precompiled Executable" src="https://github.com/user-attachments/assets/d3c9a4f8-9f31-474e-80b8-6502cc911154" />
** If you trust random people online to not have malicous code in a pre-compiled executable, feel free to download the executable. 

To download the source code and compile yourself:
<img width="1919" height="1078" alt="Source Code" src="https://github.com/user-attachments/assets/795c3957-afce-484c-b31f-689d96d86664" />
** I would always recommend downloading the source code from any repository and running the source code through Claude or any Ai tool to inspect it for anything malicious. Run "Build.bat" as administrator to compile the source code into a .exe file.

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

Create a backup of settings before changing anything so if you ever want to go back to default settings, the program has a reference to go back to. 

Interrupt Warden informs you of which usb controllers are direct to cpu and which controllers go through the chipset to the cpu. 

After making any changes, click apply then attempt to restart the device to check if changes have applied correctly. Device restart depends on device and may not always restart correctly. 
If devices are restarted without clicking apply, any changes made will be discarded. you must apply changes. 

CPU core usage graphs show Interrupts per logical processor and are system wide. Selecting a USB controller does not only show that controllers interrupts in the usage graphs, it shows all device interrupts for each CPU. 
As an example, find your usb controller that your mouse is connected to. Set the cpu affinity to a single cpu (cpu 2). Restart the usb controller or reboot your pc. After reboot, open Interrupt Warden and select the same usb controller.
You should see the cpu 2 graph highlighted. Move your mouse in a circe for a period of time and see if the number exposed for the cpu 2 graph goes up by a good amount. If so, that means the mouse interrupts are being sent to cpu 2. 

After all changes have been applied, restart pc. 
