# Interrupt-Warden

Video Quick Overview:
https://youtu.be/4BxiRTqjfvM

ALL-IN-ONE INTERRUPT TOOL

If you trust random people online to not have malicous code in a pre-compiled executable, feel free to download the executable: 
<img width="1916" height="966" alt="Pre-Compiled Executable" src="https://github.com/user-attachments/assets/f4628ad6-02ca-4927-882b-b528d097bfea" />

-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

To play it safe, download the source code and inspect it yourself or with Claude, then compile it yourself by running "Build.bat" as administrator:
<img width="1917" height="969" alt="Source Code" src="https://github.com/user-attachments/assets/05e6bd56-5b1d-430b-a465-3ee325cc6904" />

--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

Create a backup of settings before changing anything so if you ever want to go back to default settings, the program has a reference to go back to. 

Interrupt Warden informs you of which usb controllers are direct to cpu and which controllers go through the chipset to the cpu. 

After making any changes, click apply then attempt to restart the device to check if changes have applied correctly. Device restart depends on device and may not always restart correctly. 
If devices are restarted without clicking apply, any changes made will be discarded. you must apply changes. 

CPU core usage graphs show Interrupts per logical processor and are system wide. Selecting a USB controller does not only show that controllers interrupts in the usage graphs, it shows all device interrupts for each CPU. 
As an example, find your usb controller that your mouse is connected to. Set the cpu affinity to a single cpu (cpu 2). Restart the usb controller or reboot your pc. After reboot, open Interrupt Warden and select the same usb controller.
You should see the cpu 2 graph highlighted. Move your mouse in a circe for a period of time and see if the number exposed for the cpu 2 graph goes up by a good amount. If so, that means the mouse interrupts are being sent to cpu 2. 

After all changes have been applied, restart pc. 
